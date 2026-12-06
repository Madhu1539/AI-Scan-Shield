"""Ensure pytest runs hermetically against an isolated SQLite DB without live network calls."""

import os
import tempfile
from pathlib import Path

# Override env BEFORE app.core.config.get_settings() is called
_TEST_DB = Path(tempfile.gettempdir()) / "scam_shield_pytest.db"
if _TEST_DB.exists():
    _TEST_DB.unlink()

os.environ["DATABASE_URL"] = f"sqlite+aiosqlite:///{_TEST_DB.as_posix()}"
os.environ["GEMINI_API_KEY"] = ""
os.environ["SAFE_BROWSING_API_KEY"] = ""
os.environ["URLHAUS_AUTH_KEY"] = ""
os.environ["SUPABASE_URL"] = ""
os.environ["SUPABASE_ANON_KEY"] = ""
os.environ["CONTENT_HMAC_SECRET"] = "test-only-hmac-secret-32-bytes-long"

from app.core.config import get_settings  # noqa: E402

get_settings.cache_clear()
