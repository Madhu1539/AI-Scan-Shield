import hashlib
import hmac
import re
import time
from urllib.parse import urlsplit, urlunsplit

from app.schemas.analysis import AnalysisResult

EMAIL_RE = re.compile(r"\b([A-Za-z0-9._%+-])[A-Za-z0-9._%+-]*@([A-Za-z0-9.-]+\.[A-Za-z]{2,})\b")
UPI_RE = re.compile(r"\b([A-Za-z0-9._-])[A-Za-z0-9._-]*@([a-zA-Z0-9]{2,})\b")
PHONE_RE = re.compile(r"(?<!\d)(?:\+91[\s-]?)?[6-9]\d{9}(?!\d)")
CARD_OR_ACC_RE = re.compile(r"(?<!\d)(?:\d[\s-]?){11,16}(?!\d)")
OTP_CODE_RE = re.compile(r"(?i)\b(otp|pin|cvv|code)\s*(?:is|:|=)?\s*(\d{4,8})\b")
PASSWORD_SECRET_RE = re.compile(r"(?i)\b(password|passcode|passphrase)\s*(?:is|:|=)\s*(\S+)")


def redact_sensitive_data(text: str, max_length: int = 180) -> str:
    """Redact phone numbers, UPI IDs, account/card numbers, OTPs, passwords, and emails (§11)."""
    redacted = OTP_CODE_RE.sub(lambda m: f"{m.group(1)} [REDACTED]", text)
    redacted = PASSWORD_SECRET_RE.sub(lambda m: f"{m.group(1)} [REDACTED]", redacted)
    redacted = EMAIL_RE.sub(lambda m: f"{m.group(1)}***@{m.group(2)}", redacted)
    redacted = UPI_RE.sub(lambda m: f"{m.group(1)}***@{m.group(2)}", redacted)
    redacted = CARD_OR_ACC_RE.sub("[CARD/ACC REDACTED]", redacted)
    redacted = PHONE_RE.sub("[PHONE REDACTED]", redacted)
    redacted = re.sub(r"\s+", " ", redacted).strip()
    if len(redacted) > max_length:
        return redacted[: max_length - 3].rstrip() + "..."
    return redacted


def strip_url_query_for_storage(url: str) -> str:
    """Strip query params and fragments from URLs before persisting metadata (§11)."""
    try:
        parts = urlsplit(url)
        return urlunsplit((parts.scheme, parts.netloc, parts.path or "/", "", ""))
    except Exception:
        return url.split("?", 1)[0].split("#", 1)[0]


def compute_content_hmac(
    secret: str,
    user_id: str,
    scan_type: str,
    normalized_content: str,
) -> str:
    """Compute keyed HMAC-SHA256 prefixed with user namespace (§13.1).

    Plain unsalted hashes are prohibited.
    """
    msg = f"{scan_type}\0{normalized_content}".encode()
    digest = hmac.new(secret.encode("utf-8"), msg, hashlib.sha256).hexdigest()
    return f"u:{user_id}:{digest}"


class AuthenticatedScanCache:
    """Short-TTL in-memory result cache for authenticated users ONLY (§13.1).

    Guests never read or write to this cache.
    """

    def __init__(self, max_ttl_seconds: int = 600) -> None:
        self.max_ttl_seconds = min(600, max_ttl_seconds)
        self._store: dict[str, tuple[float, AnalysisResult]] = {}

    def get(self, cache_key: str) -> AnalysisResult | None:
        entry = self._store.get(cache_key)
        if not entry:
            return None
        expires_at, result = entry
        if time.monotonic() >= expires_at:
            self._store.pop(cache_key, None)
            return None
        return result.model_copy(deep=True)

    def set(self, cache_key: str, result: AnalysisResult, ttl_seconds: int | None = None) -> None:
        ttl = min(self.max_ttl_seconds, ttl_seconds or self.max_ttl_seconds)
        self._store[cache_key] = (time.monotonic() + ttl, result.model_copy(deep=True))

    def purge_user(self, user_id: str) -> int:
        prefix = f"u:{user_id}:"
        keys = [k for k in self._store if k.startswith(prefix)]
        for k in keys:
            self._store.pop(k, None)
        return len(keys)

    def clear(self) -> None:
        self._store.clear()


auth_scan_cache = AuthenticatedScanCache(max_ttl_seconds=600)
