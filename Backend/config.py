import os
from dotenv import load_dotenv

# Load the hidden .env file into memory
load_dotenv()

class Config:
    # Server settings
    HOST = os.getenv("HOST", "127.0.0.1")
    PORT = int(os.getenv("PORT", 8000))
    DEBUG = os.getenv("DEBUG", "false").lower() == "true"

    # Security settings
    BAN_DURATION_MINUTES = int(os.getenv("BAN_DURATION_MINUTES", 10))
    BAN_DURATION_SECONDS = BAN_DURATION_MINUTES * 60

    # Read the Agent Key from the OS Environment (No hardcoding!)
    AGENT_API_KEY = os.getenv("AGENT_API_KEY")

    # Read Telegram Secrets from the OS Environment
    TELEGRAM_TOKEN = os.getenv("TELEGRAM_TOKEN")
    TELEGRAM_CHAT_ID = os.getenv("TELEGRAM_CHAT_ID")

    # Whitelist (Empty for now)
    WHITELIST = []

    # Paths
    BANS_FILE = "/tmp/ai_blue_team_bans.txt"

config = Config()
