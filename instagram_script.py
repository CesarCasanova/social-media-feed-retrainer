"""
Instagram Feed Retrainer (Selenium version)
============================================
Automates Instagram interactions to retrain the recommendation algorithm
toward specific topics/themes via searches, watches, and likes.

Requirements:
    pip install selenium webdriver-manager cryptography

Usage:
    python instagram_script.py
"""
import traceback
import time
import json
import random
import argparse
import logging
import sqlite3
import shutil
import tempfile
from pathlib import Path
from dataclasses import dataclass, field
from datetime import datetime

from selenium import webdriver
from selenium.webdriver.chrome.options import Options
from selenium.webdriver.chrome.service import Service
from selenium.webdriver.common.by import By
from selenium.webdriver.common.keys import Keys
from selenium.webdriver.support.ui import WebDriverWait
from selenium.webdriver.support import expected_conditions as EC
from selenium.common.exceptions import (
    TimeoutException,
    NoSuchElementException,
    ElementNotInteractableException,
    StaleElementReferenceException,
)
from webdriver_manager.chrome import ChromeDriverManager

# ─── Logging ────────────────────────────────────────────────────────────────

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    handlers=[
        logging.StreamHandler(),
        logging.FileHandler(f"instagram_retrain_{datetime.now():%Y%m%d_%H%M%S}.log"),
    ],
)
log = logging.getLogger(__name__)


# ─── Config ──────────────────────────────────────────────────────────────────

@dataclass
class RetainConfig:
    topics: list[str]
    watch_duration_range: tuple[int, int] = (10, 20)
    posts_per_search: int = 5
    like_probability: float = 0.5
    follow_probability: float = 0.1
    comment_probability: float = 0.05
    sessions: int = 2
    delay_between_actions: tuple[float, float] = (2.0, 5.0)
    headless: bool = False
    user_data_dir: str = "./chrome_profile_copy"
    profile_directory: str = "."        # Use "." if the root is the profile
    chrome_binary: str | None = None
    cookies_json: str | None = None
    comments: list[str] = field(default_factory=lambda: [
        "Amazing content! 🔥",
        "Really love this perspective",
        "Great post! 💪",
        "Exactly what I was looking for",
        "Keep it up! 👏",
    ])

    @classmethod
    def from_json(cls, path: str) -> "RetainConfig":
        data = json.loads(Path(path).read_text())
        return cls(**data)


# ─── Driver factory ──────────────────────────────────────────────────────────

def remove_singleton_lock(cfg: RetainConfig) -> None:
    """Remove Chrome's SingletonLock files to prevent profile-in-use crashes."""
    profile_path = Path(cfg.user_data_dir).expanduser().resolve()
    # If profile_directory is ".", we check the root profile_path
    profile_dir = profile_path if cfg.profile_directory == "." else profile_path / cfg.profile_directory

    for lock_file in ["SingletonLock", "SingletonCookie", "SingletonSocket"]:
        lock_path = profile_dir / lock_file
        if lock_path.exists():
            try:
                lock_path.unlink()
                log.info(f"🔓 Removed lock file: {lock_path}")
            except Exception as e:
                log.warning(f"⚠️ Could not remove lock file {lock_path}: {e}")


def build_driver(cfg: RetainConfig) -> webdriver.Chrome:
    options = Options()

    # ── Real Chrome profile ──────────────────────────────────────────────────
    profile_path = str(Path(cfg.user_data_dir).expanduser().resolve())
    log.info(f"📂 Using profile path: {profile_path}")
    log.info(f"📂 Using profile directory: {cfg.profile_directory}")
    options.add_argument(f"--user-data-dir={profile_path}")
    if cfg.profile_directory != ".":
        options.add_argument(f"--profile-directory={cfg.profile_directory}")

    if cfg.chrome_binary:
        options.binary_location = cfg.chrome_binary

    if cfg.headless:
        options.add_argument("--headless=new")

    # Reduce bot-detection signals
    options.add_argument("--disable-blink-features=AutomationControlled")
    options.add_experimental_option("excludeSwitches", ["enable-automation"])
    options.add_experimental_option("useAutomationExtension", False)

    # Stability / crash prevention
    options.add_argument("--no-sandbox")
    options.add_argument("--disable-dev-shm-usage")
    options.add_argument("--no-first-run")
    options.add_argument("--no-default-browser-check")
    options.add_argument("--disable-extensions")
    options.add_argument("--disable-popup-blocking")
    options.add_argument("--window-size=1280,800")
    options.add_argument("--lang=en-US")

    service = Service(ChromeDriverManager().install())
    driver = webdriver.Chrome(service=service, options=options)

    # ── Inject Instagram cookies ─────────────────────────────────────────────
    if cfg.cookies_json:
        cookies = load_cookies_from_file(cfg.cookies_json)
    else:
        cookies = extract_instagram_cookies(cfg)

    if cookies:
        inject_cookies(driver, cookies)
    else:
        log.warning("No cookies injected — relying on profile's existing session.")

    # Patch navigator.webdriver to avoid easy detection
    driver.execute_cdp_cmd(
        "Page.addScriptToEvaluateOnNewDocument",
        {"source": "Object.defineProperty(navigator, 'webdriver', {get: () => undefined})"},
    )

    return driver


# ─── Cookie Handler ───────────────────────────────────────────

def _get_linux_encryption_key() -> bytes:
    """Derive Chrome's AES-GCM cookie encryption key on Linux."""
    from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.backends import default_backend

    password = b"peanuts"
    salt = b"saltysalt"
    iterations = 1

    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA1(),
        length=16,
        salt=salt,
        iterations=iterations,
        backend=default_backend(),
    )
    return kdf.derive(password)


def _decrypt_cookie_value(encrypted_value: bytes, key: bytes) -> str:
    """Decrypt a Chrome cookie value (Linux v10 AES-CBC)."""
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    from cryptography.hazmat.backends import default_backend

    if not encrypted_value:
        return ""

    if encrypted_value[:3] == b"v10":
        iv = b" " * 16
        payload = encrypted_value[3:]
        cipher = Cipher(algorithms.AES(key), modes.CBC(iv), backend=default_backend())
        decryptor = cipher.decryptor()
        decrypted = decryptor.update(payload) + decryptor.finalize()
        pad_len = decrypted[-1]
        return decrypted[:-pad_len].decode("utf-8", errors="ignore")

    return encrypted_value.decode("utf-8", errors="ignore")


def extract_instagram_cookies(cfg: RetainConfig) -> list[dict]:
    """Extract and decrypt Instagram cookies from Chrome's SQLite Cookies DB on Linux."""
    profile_path = Path(cfg.user_data_dir).expanduser().resolve()
    profile_dir = profile_path if cfg.profile_directory == "." else profile_path / cfg.profile_directory
    cookies_db = profile_dir / "Cookies"

    if not cookies_db.exists():
        log.warning(f"Cookies DB not found at: {cookies_db}")
        return []

    log.info(f"🔍 Reading cookies from: {cookies_db}")
    key = _get_linux_encryption_key()

    tmp = Path(tempfile.mktemp(suffix=".db"))
    shutil.copy2(cookies_db, tmp)

    ig_cookies = []
    try:
        conn = sqlite3.connect(str(tmp))
        conn.row_factory = sqlite3.Row
        cur = conn.cursor()

        cur.execute("""
            SELECT name, value, encrypted_value, host_key, path,
                   is_secure, is_httponly, samesite
            FROM cookies
            WHERE host_key LIKE '%instagram.com%'
            ORDER BY name
        """)
        rows = cur.fetchall()
        conn.close()

        for row in rows:
            value = row["value"]
            if not value and row["encrypted_value"]:
                value = _decrypt_cookie_value(bytes(row["encrypted_value"]), key)

            if value:
                ig_cookies.append({
                    "name":     row["name"],
                    "value":    value,
                    "domain":   row["host_key"],
                    "path":     row["path"],
                    "secure":   bool(row["is_secure"]),
                    "httpOnly": bool(row["is_httponly"]),
                    "sameSite": {0: "None", 1: "Lax", 2: "Strict"}.get(row["samesite"], "None"),
                })
    finally:
        tmp.unlink(missing_ok=True)

    log.info(f"🍪 Extracted {len(ig_cookies)} Instagram cookies")
    return ig_cookies


def load_cookies_from_file(path: str) -> list[dict]:
    """Load cookies from a JSON file."""
    cookies = json.loads(Path(path).read_text())
    normalized = []
    for c in cookies:
        normalized.append({
            "name":     c.get("name", ""),
            "value":    c.get("value", ""),
            "domain":   c.get("domain", ".instagram.com"),
            "path":     c.get("path", "/"),
            "secure":   c.get("secure", False),
            "httpOnly": c.get("httpOnly", False),
            "sameSite": c.get("sameSite", "None"),
        })
    return normalized


def inject_cookies(driver: webdriver.Chrome, cookies: list[dict]) -> None:
    """Inject cookies into the Selenium session."""
    driver.get("https://www.instagram.com/")
    time.sleep(3)

    injected = 0
    for cookie in cookies:
        try:
            cookie_copy = cookie.copy()            
            if cookie_copy["domain"].startswith("."):
                cookie_copy["domain"] = cookie_copy["domain"][1:]
            driver.add_cookie(cookie_copy)
            injected += 1
        except Exception:
            pass

    log.info(f"💉 Injected {injected}/{len(cookies)} cookies")
    driver.refresh()
    time.sleep(4)


# ─── Human behaviors ─────────────────────────────────────────────────────────

def human_delay(low: float = 1.0, high: float = 3.5) -> None:
    time.sleep(random.uniform(low, high))


def human_scroll(driver: webdriver.Chrome, direction: str = "down", amount: int | None = None) -> None:
    delta = amount or random.randint(300, 700)
    delta = delta if direction == "down" else -delta
    driver.execute_script(f"window.scrollBy(0, {delta});")
    time.sleep(random.uniform(0.5, 1.2))


def safe_click(driver: webdriver.Chrome, element) -> bool:
    try:
        element.click()
        return True
    except Exception:
        try:
            driver.execute_script("arguments[0].click();", element)
            return True
        except Exception:
            return False


def find_element_safe(driver: webdriver.Chrome, *selectors: tuple[str, str]):
    for by, value in selectors:
        try:
            el = driver.find_element(by, value)
            if el.is_displayed():
                return el
        except NoSuchElementException:
            continue
    return None


# ─── Core Instagram actions ──────────────────────────────────────────────────

def search_and_interact(driver: webdriver.Chrome, topic: str, cfg: RetainConfig) -> int:
    """Search for a topic/hashtag and interact with posts."""
    log.info(f"🔍 Searching topic: '{topic}'")
    
    # Instagram search URL for hashtags
    if not topic.startswith("#"):
        search_topic = f"#{topic.replace(' ', '')}"
    else:
        search_topic = topic
        
    #search_url = f"https://www.instagram.com/explore/tags/{search_topic[1:]}/"
    search_url = f"https://www.instagram.com/explore/search/keyword/?q={search_topic[1:]}"
    log.info(f"🔍 Searching topic: '{search_url}'")
    
    driver.get(search_url)
    human_delay(4, 7)

    posts_interacted = 0
    try:
        # Get all post links
        posts = driver.find_elements(By.CSS_SELECTOR, "a[href*='/p/'], a[href*='/reels/']")
        if not posts:
            log.warning("  No posts found for this topic.")
            return 0

        # Interact with a few posts
        to_interact = min(len(posts), cfg.posts_per_search)
        for i in range(to_interact):
            try:
                # Re-fetch posts because list might be stale after navigation
                posts = driver.find_elements(By.CSS_SELECTOR, "a[href*='/p/']")
                if i >= len(posts): break
                
                post = posts[i]
                driver.execute_script("arguments[0].scrollIntoView({block: 'center'});", post)
                human_delay(1, 2)
                safe_click(driver, post)
                human_delay(3, 5)

                # Simulate "watching"
                watch_time = random.uniform(*cfg.watch_duration_range)
                log.info(f"  ▶ Viewing post/reel {posts_interacted + 1}/{cfg.posts_per_search} for {watch_time:.1f}s")
                time.sleep(watch_time)

                maybe_like(driver, cfg)
                maybe_follow(driver, cfg)
                
                posts_interacted += 1
                
                # Close the post modal (hit Escape or click close button)
                webdriver.ActionChains(driver).send_keys(Keys.ESCAPE).perform()
                human_delay(1, 2)
                
            except Exception as e:
                log.info(f"  Error on individual post: {e}")
                driver.get(search_url)
                human_delay(2, 4)

    except Exception as e:
        log.error(f"  Search failed: {e}")

    return posts_interacted


def maybe_like(driver: webdriver.Chrome, cfg: RetainConfig) -> None:
    if random.random() > cfg.like_probability:
        return
    
    # Instagram like button has aria-label="Like"
    btn = find_element_safe(
        driver,
        (By.CSS_SELECTOR, "span[aria-label='Like']"),
        (By.CSS_SELECTOR, "svg[aria-label='Like']"), # Sometimes it's the SVG itself
        (By.XPATH, "//section//button//*[local-name()='svg' and @aria-label='Like']/ancestor::button")
    )
    
    if btn:
        if safe_click(driver, btn):
            log.info("  ❤️  Liked")
            human_delay(0.5, 1.5)
    else:
        # Check if already liked (aria-label="Unlike")
        if find_element_safe(driver, (By.CSS_SELECTOR, "svg[aria-label='Unlike']")):
            log.info("  ❤️  Already liked")


def maybe_follow(driver: webdriver.Chrome, cfg: RetainConfig) -> None:
    if random.random() > cfg.follow_probability:
        return
        
    btn = find_element_safe(
        driver,
        (By.XPATH, "//button[text()='Follow']"),
        (By.XPATH, "//div[text()='Follow']/ancestor::button")
    )
    
    if btn:
        if safe_click(driver, btn):
            log.info("  ➕ Followed")
            human_delay(1, 2)


def browse_reels(driver: webdriver.Chrome, duration_seconds: int = 60) -> None:
    """Browse Instagram Reels tab."""
    log.info(f"🎬 Browsing Reels for {duration_seconds}s...")
    driver.get("https://www.instagram.com/reels/")
    human_delay(4, 6)

    end_time = time.time() + duration_seconds
    while time.time() < end_time:
        watch_time = random.uniform(8, 15)
        log.info(f"  📽 Watching Reel for {watch_time:.1f}s...")
        time.sleep(watch_time)

        if random.random() < 0.3:
            maybe_like(driver, RetainConfig(topics=[])) # Temporary config for FYP-like behavior

        # Next Reel (Arrow Down or scroll)
        webdriver.ActionChains(driver).send_keys(Keys.ARROW_DOWN).perform()
        time.sleep(random.uniform(1, 2))


# ─── Session orchestrator ────────────────────────────────────────────────────

def run_session(driver: webdriver.Chrome, cfg: RetainConfig, session_num: int):
    log.info(f"\n{'='*50}")
    log.info(f"🚀 Session {session_num}/{cfg.sessions} starting")
    log.info(f"{'='*50}")

    for topic in cfg.topics:
        search_and_interact(driver, topic, cfg)
        human_delay(*cfg.delay_between_actions)

    browse_reels(driver, duration_seconds=60)


def main(cfg: RetainConfig) -> None:
    remove_singleton_lock(cfg)
    driver = build_driver(cfg)

    try:
        for i in range(1, cfg.sessions + 1):
            run_session(driver, cfg, i)
            if i < cfg.sessions:
                wait = random.uniform(60, 120)
                log.info(f"⏳ Cooling down {wait:.0f}s before next session...")
                time.sleep(wait)
    except KeyboardInterrupt:
        log.info("🛑 Script stopped by user.")
    except Exception:
        traceback.print_exc()
    finally:
        driver.quit()


if __name__ == "__main__":
    # Default config for testing
    config = RetainConfig(
        topics=[
            "fitness motivation",
            "crossfit",
            "bodybuilding",
            "male fitness",
            "workout routine",
            "gym transformation"
        ],
        sessions=5,
        posts_per_search=15,
        like_probability=0,
        follow_probability=0,
        user_data_dir="./chrome_profile_copy",
        profile_directory=".",
        cookies_json="./cookies/instagram_cookies.json"
    )

    main(config)
