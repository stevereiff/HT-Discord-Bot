"""
config.py — centralised secret and settings loader

All other modules import from here. No module should ever read
os.environ directly or hardcode credentials.
"""

import os
from pathlib import Path

from dotenv import load_dotenv

# Load .env from the project root (or wherever the process is launched from)
load_dotenv(Path(__file__).parent / ".env")


def _require(key: str) -> str:
    """Read a required env var; raise early with a clear message if missing."""
    value = os.getenv(key)
    if not value:
        raise EnvironmentError(
            f"Missing required environment variable: {key}\n"
            f"Add it to your .env file."
        )
    return value


# ---------------------------------------------------------------------------
# Discord
# ---------------------------------------------------------------------------
DISCORD_BOT_TOKEN: str = _require("DISCORD_BOT_TOKEN")

# ---------------------------------------------------------------------------
# Hattrick CHPP
# ---------------------------------------------------------------------------
CHPP_CONSUMER_KEY:    str = _require("CHPP_CONSUMER_KEY")
CHPP_CONSUMER_SECRET: str = _require("CHPP_CONSUMER_SECRET")

# ---------------------------------------------------------------------------
# Polling settings
# ---------------------------------------------------------------------------
POLL_INTERVAL_SECONDS: int = int(os.getenv("POLL_INTERVAL_SECONDS", "45"))
