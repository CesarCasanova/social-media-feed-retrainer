# Social Media Feed Retrainer 🚀

Automate interactions on TikTok and Instagram to retrain the recommendation algorithm toward specific topics via searches, watches, and likes.

## 📌 Overview

This project provides two Python scripts that use Selenium to simulate human-like behavior on social media platforms. By searching for specific keywords and interacting with the top results, you can "force-feed" the algorithm new data to change what appears on your "For You" page (TikTok) or "Explore" feed (Instagram).

## ✨ Features

- **TikTok & Instagram Support**: Dedicated scripts for both platforms.
- **Human-Like Behavior**: Random delays, variable watch times, and natural scrolling.
- **Session-Based Execution**: Run multiple sessions with cooling-down periods to avoid detection.
- **Cookie Injection**: Extract session cookies directly from your local Chrome profile for seamless login.
- **Configurable Interactions**: Set probabilities for likes, follows, and comments.

## 🛠 Prerequisites

- **OS**: Linux (tested)
- **Python**: 3.8+
- **Chrome Browser**: Installed locally.
- **Dependencies**:
  ```bash
  pip install selenium webdriver-manager cryptography
  ```

## 🚀 Setup

### 1. Copy your Chrome Profile
To ensure the script uses your logged-in session, copy your Chrome profile to the project root:

```bash
# Example for a specific profile (adjust 'Profile 10' to your actual profile name)
cp -r ~/.config/google-chrome/Profile\ 10 ./chrome_profile_copy
```

### 2. Prepare Cookies (Optional but Recommended)
The scripts can extract cookies from the copied profile, but you can also provide a `cookies.json` file for more reliability.

```bash
mkdir -p cookies
# Save your exported cookies from extensions like 'Cookie-Editor' here.
```

## 📈 Usage

### Run the TikTok Retrainer
```bash
python3 tiktok_script.py
```

### Run the Instagram Retrainer
```bash
python3 instagram_script.py
```

### Configuration
You can edit the `if __name__ == "__main__":` block in each script to customize:
- `topics`: List of keywords to search for.
- `sessions`: Number of times to run the retraining loop.
- `like_probability`: Chance (0.0 to 1.0) of liking a post.
- `watch_duration_range`: (min, max) seconds to watch each video/post.

## 🛑 Warning

Automating social media interactions can lead to account restrictions or bans. 
- **Use with caution**.
- **Don't overdo it**: Keep session counts and interaction probabilities low.
- Most social media platforms have strict anti-bot measures.

## 📝 License
This project is for educational purposes only. Use at your own risk.