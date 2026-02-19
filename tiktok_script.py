"""
TikTok Feed Retrainer (Selenium version)
=========================================
Automates TikTok interactions to retrain the recommendation algorithm
toward specific topics/themes via searches, watches, and likes.

Requirements:
    pip install -r requirements.txt

Usage:
    python tiktok_retrain.py --config config.json
    python tiktok_retrain.py --topics "python programming" "machine learning" --sessions 3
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
        logging.FileHandler(f"tiktok_retrain_{datetime.now():%Y%m%d_%H%M%S}.log"),
    ],
)
log = logging.getLogger(__name__)


# ─── Config ──────────────────────────────────────────────────────────────────

@dataclass
class RetainConfig:
    topics: list[str]
    watch_duration_range: tuple[int, int] = (8, 15)
    videos_per_search: int = 5
    like_probability: float = 0.6
    follow_probability: float = 0.15
    comment_probability: float = 0.05
    sessions: int = 2
    delay_between_actions: tuple[float, float] = (1.5, 4.0)
    headless: bool = False
    user_data_dir: str = "./tiktok_profile"
    profile_directory: str = "Default"        # "Default", "Profile 1", "Profile 2"...
    chrome_binary: str | None = None          # None = let Selenium find Chrome automatically
    cookies_json: str | None = None           # Path to manually exported cookies.json (optional)
    comments: list[str] = field(default_factory=lambda: [
        "This is amazing! 🔥",
        "Learned so much from this",
        "Keep it up! 💪",
        "This is exactly what I needed",
        "Incredible content 👏",
    ])

    @classmethod
    def from_json(cls, path: str) -> "RetainConfig":
        data = json.loads(Path(path).read_text())
        return cls(**data)

    @classmethod
    def from_args(cls, args: argparse.Namespace) -> "RetainConfig":
        return cls(
            topics=args.topics,
            sessions=args.sessions,
            headless=args.headless,
            like_probability=args.like_prob,
        )


# ─── Driver factory ──────────────────────────────────────────────────────────

def remove_singleton_lock(cfg: RetainConfig) -> None:
    """Remove Chrome's SingletonLock files to prevent profile-in-use crashes."""
    profile_path = Path(cfg.user_data_dir).expanduser().resolve()
    profile_dir = profile_path / cfg.profile_directory

    for lock_file in ["SingletonLock", "SingletonCookie", "SingletonSocket"]:
        lock_path = profile_dir / lock_file
        if lock_path.exists():
            lock_path.unlink()
            log.info(f"🔓 Removed lock file: {lock_path}")


def build_driver(cfg: RetainConfig) -> webdriver.Chrome:
    options = Options()

    # ── Real Chrome profile ──────────────────────────────────────────────────
    profile_path = str(Path(cfg.user_data_dir).expanduser().resolve())
    log.info(f"📂 Using profile path: {profile_path}")
    log.info(f"📂 Using profile directory: {cfg.profile_directory}")
    options.add_argument(f"--user-data-dir={profile_path}")
    options.add_argument(f"--profile-directory={cfg.profile_directory}")

    # ── Chrome binary (optional) ─────────────────────────────────────────────
    # Set chrome_binary in config.json if Chrome is not on PATH
    # Linux:   /usr/bin/google-chrome
    # macOS:   /Applications/Google Chrome.app/Contents/MacOS/Google Chrome
    # Windows: C:\Program Files\Google\Chrome\Application\chrome.exe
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
    options.add_argument("--disable-background-networking")
    options.add_argument("--disable-sync")
    options.add_argument("--disable-translate")
    options.add_argument("--metrics-recording-only")
    options.add_argument("--window-size=1280,800")
    options.add_argument("--lang=en-US")

    service = Service(ChromeDriverManager().install())
    driver = webdriver.Chrome(service=service, options=options)

    # ── Inject TikTok cookies ─────────────────────────────────────────────
    if cfg.cookies_json:
        cookies = load_cookies_from_file(cfg.cookies_json)
    else:
        cookies = extract_tiktok_cookies(cfg)

    if not cookies:
        raise Exception("No cookies available — will attempt manual login.")
    
    inject_cookies(driver, cookies)

    # Patch navigator.webdriver to avoid easy detection
    driver.execute_cdp_cmd(
        "Page.addScriptToEvaluateOnNewDocument",
        {"source": "Object.defineProperty(navigator, 'webdriver', {get: () => undefined})"},
    )

    return driver


# ─── Cookie injection ───────────────────────────────────────────

def _get_linux_encryption_key(profile_root: Path) -> bytes:
    """
    Derive Chrome's AES-GCM cookie encryption key on Linux.
    Chrome derives it from a hardcoded password via PBKDF2 with the
    'peanuts' salt — no keyring needed on Linux.
    """
    from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.backends import default_backend

    # Chrome on Linux uses a fixed password 'peanuts' by default
    # unless the user has a keyring set up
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
    """
    Decrypt a Chrome cookie value encrypted with AES-128-CBC (Linux v10 prefix).
    Format: b'v10' + iv (16 bytes) + ciphertext
    """
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    from cryptography.hazmat.backends import default_backend

    if not encrypted_value:
        return ""

    # v10 prefix = AES-CBC (Linux)
    if encrypted_value[:3] == b"v10":
        iv = b" " * 16          # Chrome Linux uses 16 spaces as IV
        payload = encrypted_value[3:]
        cipher = Cipher(
            algorithms.AES(key),
            modes.CBC(iv),
            backend=default_backend(),
        )
        decryptor = cipher.decryptor()
        decrypted = decryptor.update(payload) + decryptor.finalize()
        # Strip PKCS7 padding
        pad_len = decrypted[-1]
        return decrypted[:-pad_len].decode("utf-8", errors="ignore")

    # v11+ prefix = AES-GCM (newer Chrome / macOS / Windows — needs OS keyring)
    if encrypted_value[:3] in (b"v11", b"v12", b"v13"):
        log.warning(
            "⚠️  Cookie uses AES-GCM (v11+) encryption — requires OS keyring decryption.\n"
            "    Use Option B: export cookies.json manually with Cookie-Editor extension."
        )
        return ""

    # Unencrypted fallback (old Chrome versions)
    return encrypted_value.decode("utf-8", errors="ignore")


def extract_tiktok_cookies(cfg: RetainConfig) -> list[dict]:
    """
    Extract and decrypt TikTok cookies from Chrome's SQLite Cookies DB on Linux.
    Handles both encrypted (v10 AES-CBC) and plain-text cookie values.
    """
    profile_path = Path(cfg.user_data_dir).expanduser().resolve()
    cookies_db   = profile_path / cfg.profile_directory / "Cookies"

    if not cookies_db.exists():
        raise FileNotFoundError(
            f"Cookies DB not found at: {cookies_db}\n"
            f"Check your user_data_dir and profile_directory in config.json"
        )

    log.info(f"🔍 Reading cookies from: {cookies_db}")

    # Derive decryption key
    key = _get_linux_encryption_key(profile_path)

    # Copy DB to temp — Chrome locks the original
    tmp = Path(tempfile.mktemp(suffix=".db"))
    shutil.copy2(cookies_db, tmp)

    tiktok_cookies = []
    try:
        conn = sqlite3.connect(str(tmp))
        conn.row_factory = sqlite3.Row
        cur = conn.cursor()

        # Fetch both value (plain) and encrypted_value columns
        cur.execute("""
            SELECT name, value, encrypted_value, host_key, path,
                   is_secure, is_httponly, samesite
            FROM cookies
            WHERE host_key LIKE '%tiktok.com%'
            ORDER BY name
        """)
        rows = cur.fetchall()
        conn.close()

        log.info(f"  Found {len(rows)} raw TikTok cookie rows in DB")

        for row in rows:
            # Prefer plain value; fall back to decrypting encrypted_value
            value = row["value"]
            if not value and row["encrypted_value"]:
                value = _decrypt_cookie_value(bytes(row["encrypted_value"]), key)

            if not value:
                log.info(f"  Skipping cookie '{row['name']}' — could not decrypt")
                continue

            tiktok_cookies.append({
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

    log.info(f"🍪 Successfully extracted {len(tiktok_cookies)} TikTok cookies")

    if not tiktok_cookies:
        log.warning(
            "⚠️  0 cookies extracted. Possible causes:\n"
            "    1. Wrong profile path — check user_data_dir + profile_directory in config.json\n"
            "    2. Cookies use v11+ AES-GCM — export manually with Cookie-Editor extension\n"
            "    3. You are not logged into TikTok in this Chrome profile"
        )

    return tiktok_cookies


def load_cookies_from_file(path: str) -> list[dict]:
    """Load cookies from a manually exported JSON file (e.g. via Cookie-Editor extension)."""
    cookies = json.loads(Path(path).read_text())
    # Normalize Cookie-Editor format → Selenium format
    normalized = []
    for c in cookies:
        normalized.append({
            "name":     c.get("name", ""),
            "value":    c.get("value", ""),
            "domain":   c.get("domain", ".tiktok.com"),
            "path":     c.get("path", "/"),
            "secure":   c.get("secure", False),
            "httpOnly": c.get("httpOnly", False),
            "sameSite": c.get("sameSite", "None"),
        })
    log.info(f"🍪 Loaded {len(normalized)} cookies from {path}")
    return normalized


def inject_cookies(driver: webdriver.Chrome, cookies: list[dict]) -> None:
    """
    Inject cookies into the Selenium session.
    Must navigate to the domain first before adding cookies.
    """
    # Land on TikTok domain so cookies are accepted
    driver.get("https://www.tiktok.com/")
    time.sleep(2)

    injected = 0
    for cookie in cookies:
        try:
            # Selenium requires domain without leading dot for add_cookie
            cookie_copy = cookie.copy()            
            if cookie_copy["domain"].startswith("."):
                cookie_copy["domain"] = cookie_copy["domain"][1:]
            driver.add_cookie(cookie_copy)
            injected += 1
        except Exception as e:
            print(f"  Skipped cookie {cookie.get('name')}: {e}")

    log.info(f"💉 Injected {injected}/{len(cookies)} cookies")

    # Reload to apply session
    driver.refresh()
    time.sleep(3)




def human_delay(low: float = 1.0, high: float = 3.5) -> None:
    time.sleep(random.uniform(low, high))


def human_scroll(driver: webdriver.Chrome, direction: str = "down", amount: int | None = None) -> None:
    delta = amount or random.randint(300, 700)
    delta = delta if direction == "down" else -delta
    driver.execute_script(f"window.scrollBy(0, {delta});")
    time.sleep(random.uniform(0.3, 0.9))


def safe_click(driver: webdriver.Chrome, element) -> bool:
    """Click via JS as fallback if normal click fails."""
    try:
        element.click()
        return True
    except (ElementNotInteractableException, StaleElementReferenceException):
        try:
            driver.execute_script("arguments[0].click();", element)
            return True
        except Exception:
            return False


def find_element_safe(driver: webdriver.Chrome, *selectors: tuple[str, str]):
    """Try multiple (By, value) pairs, return first visible match or None."""
    for by, value in selectors:
        try:
            el = driver.find_element(by, value)
            if el.is_displayed():
                return el
        except NoSuchElementException:
            continue
    return None


# ─── Core TikTok actions ─────────────────────────────────────────────────────


def search_and_watch(driver: webdriver.Chrome, topic: str, cfg: RetainConfig) -> int:
    """Search for a topic and interact with N videos."""
    log.info(f"🔍 Searching: '{topic}'")

    search_url = f"https://www.tiktok.com/search?q={topic.replace(' ', '+')}"
    driver.get(search_url)
    human_delay(2, 5)

    # Switch to Videos tab if available
    try:
        tabs = driver.find_elements(By.CSS_SELECTOR, '#search-tabs .tux-web-canary')
        for tab in tabs:
            if tab.text.lower() == "vídeos":
                safe_click(driver, tab)
                human_delay(2, 5)
                break
    except Exception:
        traceback.print_exc()
        raise Exception("Failed to switch to Videos tab")

    watched = 0
    attempts = 0

    while watched < cfg.videos_per_search and attempts < cfg.videos_per_search * 3:
        attempts += 1

        # TikTok changes class names often — try multiple selectors
        cards = driver.find_elements(By.CSS_SELECTOR, '[data-e2e="search_video-item"]')
        if not cards:
            cards = driver.find_elements(By.CSS_SELECTOR, 'div[class*="DivItemContainer"]')
        if not cards:
            cards = driver.find_elements(By.CSS_SELECTOR, 'div[class*="VideoFeed"] a')

        if not cards:
            log.warning("  No video cards found, scrolling...")
            human_scroll(driver)
            human_delay(1, 2)
            continue

        target_idx = min(watched, len(cards) - 1)
        card = cards[target_idx]

        try:
            driver.execute_script("arguments[0].scrollIntoView({block: 'center'});", card)
            human_delay(0.5, 1.5)
            safe_click(driver, card)
            human_delay(1, 2)

            watch_time = random.uniform(*cfg.watch_duration_range)
            log.info(f"  ▶ Watching video {watched + 1}/{cfg.videos_per_search} for {watch_time:.1f}s")
            time.sleep(watch_time)

            maybe_like(driver, cfg)
            maybe_follow(driver, cfg)
            maybe_comment(driver, cfg)

            watched += 1
            driver.back()
            human_delay(*cfg.delay_between_actions)

        except Exception as e:
            log.info(f"  Error on video card: {e}")
            try:
                driver.back()
            except Exception:
                driver.get(search_url)
            human_delay(1, 2)

    log.info(f"  ✅ Watched {watched} videos for '{topic}'")
    return watched

def is_already_liked(driver: webdriver.Chrome) -> bool:
    """
    Return True if the current video is already liked.
    TikTok marks the like button with aria-pressed='true'
    or adds 'liked'/'active' to its class when active.
    """
    selectors = [
        '[data-e2e="browse-like-icon"]',
    ]
    for sel in selectors:
        try:
            btn = driver.find_element(By.CSS_SELECTOR, sel)
            # Check aria-pressed attribute
            aria = btn.get_attribute("aria-pressed")
            if aria == "true":
                return True
            # Check parent container for active/liked class
            parent = btn.find_element(By.XPATH, "./..")
            classes = (parent.get_attribute("class") or "").lower()
            if "liked" in classes or "active" in classes:
                return True
            # Check the svg/path fill color — TikTok turns it red (#fe2c55) when liked
            try:
                svg = btn.find_element(By.TAG_NAME, "svg")
                fill = (svg.get_attribute("fill") or "").lower()
                if fill in ("#fe2c55", "red", "rgb(254, 44, 85)"):
                    return True
            except NoSuchElementException:
                pass
        except NoSuchElementException:
            continue
    return False


def maybe_like(driver: webdriver.Chrome, cfg: RetainConfig) -> None:
    if random.random() > cfg.like_probability:
        return
    btn = find_element_safe(
        driver,
        (By.CSS_SELECTOR, '[data-e2e="browse-like-icon"]'),
    )
    
    if not btn:
        return

    if is_already_liked(driver):
        log.info("  ❤️  Already liked — skipping")
        return

    if safe_click(driver, btn):
        log.info("  ❤️  Liked")
        human_delay(0.5, 1.2)


def maybe_follow(driver: webdriver.Chrome, cfg: RetainConfig) -> None:
    if random.random() > cfg.follow_probability:
        return
    btn = find_element_safe(
        driver,
        (By.CSS_SELECTOR, '[data-e2e="follow-button"]'),
        (By.CSS_SELECTOR, '[data-e2e="browse-follow-button"]'),
    )
    if btn:
        try:
            text = btn.text.lower()
            if "follow" in text and "following" not in text:
                if safe_click(driver, btn):
                    log.info("  ➕ Followed creator")
                    human_delay(0.5, 1.2)
        except StaleElementReferenceException:
            pass


def maybe_comment(driver: webdriver.Chrome, cfg: RetainConfig) -> None:
    if random.random() > cfg.comment_probability:
        return
    try:
        btn = find_element_safe(
            driver,
            (By.CSS_SELECTOR, '[data-e2e="comment-icon"]'),
            (By.CSS_SELECTOR, '[data-e2e="browse-comment-icon"]'),
        )
        if not btn:
            return
        safe_click(driver, btn)
        human_delay(1, 2)

        input_box = find_element_safe(
            driver,
            (By.CSS_SELECTOR, '[data-e2e="comment-input"]'),
            (By.CSS_SELECTOR, 'div[contenteditable="true"]'),
        )
        if input_box:
            text = random.choice(cfg.comments)
            input_box.click()
            for char in text:
                input_box.send_keys(char)
                time.sleep(random.uniform(0.05, 0.15))
            input_box.send_keys(Keys.RETURN)
            log.info(f"  💬 Commented: '{text}'")
            human_delay(1, 2)
            input_box.send_keys(Keys.ESCAPE)
    except Exception as e:
        log.info(f"  Comment failed: {e}")


def browse_fyp(driver: webdriver.Chrome, duration_seconds: int = 60) -> None:
    """Browse For You Page to let the algorithm absorb signals."""
    log.info(f"📱 Browsing FYP for {duration_seconds}s...")
    driver.get("https://www.tiktok.com/foryou")
    human_delay(2, 4)

    end_time = time.time() + duration_seconds
    while time.time() < end_time:
        time.sleep(random.uniform(5, 12))

        if random.random() < 0.4:
            btn = find_element_safe(
                driver,
                (By.CSS_SELECTOR, '[data-e2e="like-icon"]'),
                (By.CSS_SELECTOR, '[data-e2e="browse-like-icon"]'),
            )
            if btn:
                safe_click(driver, btn)
                log.info("  ❤️  FYP like")

        try:
            body = driver.find_element(By.TAG_NAME, "body")
            body.send_keys(Keys.ARROW_DOWN)
        except Exception:
            human_scroll(driver)

        time.sleep(random.uniform(0.5, 1.5))


# ─── Session orchestrator ────────────────────────────────────────────────────

def run_session(driver: webdriver.Chrome, cfg: RetainConfig, session_num: int) -> dict:
    stats = {"session": session_num, "topics": {}}

    log.info(f"\n{'='*50}")
    log.info(f"🚀 Session {session_num}/{cfg.sessions} starting")
    log.info(f"{'='*50}")

    topics = cfg.topics.copy()
    #random.shuffle(topics)

    for topic in topics:
        watched = search_and_watch(driver, topic, cfg)
        stats["topics"][topic] = watched
        human_delay(*cfg.delay_between_actions)

    browse_fyp(driver, duration_seconds=45)
    return stats


def main(cfg: RetainConfig) -> None:
    all_stats = []

    # ── Build driver with a clean profile (no session) ───────────────────────
    # We don't rely on profile copying anymore — we inject cookies directly.
    # Use a minimal throw-away profile so there are no lock conflicts.
    remove_singleton_lock(cfg)
    driver = build_driver(cfg)

    try:

        # ── Run sessions ──────────────────────────────────────────────────────
        for i in range(1, cfg.sessions + 1):
            stats = run_session(driver, cfg, i)
            all_stats.append(stats)

            if i < cfg.sessions:
                wait = random.uniform(30, 90)
                log.info(f"⏳ Cooling down {wait:.0f}s before next session...")
                time.sleep(wait)
    finally:
        driver.quit()

    log.info("\n📊 Summary:")
    for s in all_stats:
        log.info(f"  Session {s['session']}: {s['topics']}")


# ─── Entry point ─────────────────────────────────────────────────────────────

if __name__ == "__main__":
    cfg = RetainConfig(
        topics=[
            "python programming",
            "python tutorial",
            "python for beginners",
            "python projects",
            "python tips",
            "python tricks",
            "python hacks",
            "python code",
            "python script"
        ],
        sessions=10,
        videos_per_search=25,
        like_probability=0,
        follow_probability=0,
        comment_probability=0,
        user_data_dir="./chrome_profile_copy",
        profile_directory=".",
        cookies_json="./cookies/tiktok_cookies.json"
    )

    main(cfg)