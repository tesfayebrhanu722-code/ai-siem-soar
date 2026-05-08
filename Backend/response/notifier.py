import requests
from utils.geoip import get_geo_info
from config import config  # <-- Import the secure config!

def send_telegram_alert(attack_type, ip, severity, message):
    """Sends a formatted alert to your phone via Telegram"""
    
    # Security check: If keys aren't set in .env, don't crash, just skip.
    if not config.TELEGRAM_TOKEN or not config.TELEGRAM_CHAT_ID:
        print("⚠️ Telegram keys not found in .env, skipping alert.")
        return

    if severity == "critical":
        icon = "🚨 *CRITICAL THREAT*"
    elif severity == "high":
        icon = "🛑 *HIGH ALERT*"
    else:
        icon = "⚠️ *WARNING*"

    location_name, flag = get_geo_info(ip)

    text = (
        f"{icon}\n\n"
        f"🛡️ *Detection Engine:* {attack_type}\n"
        f"🌐 *Attacker IP:* `{ip}`\n"
        f"📍 *Location:* {flag} {location_name}\n"
        f"📝 *Details:*\n`{message}`"
    )

    url = f"https://api.telegram.org/bot{config.TELEGRAM_TOKEN}/sendMessage"
    payload = {
        "chat_id": config.TELEGRAM_CHAT_ID,
        "text": text,
        "parse_mode": "Markdown"
    }

    try:
        res = requests.post(url, json=payload, timeout=3)
        if res.status_code != 200:
            print(f"❌ Telegram API Error: {res.text}")
    except Exception as e:
        pass
