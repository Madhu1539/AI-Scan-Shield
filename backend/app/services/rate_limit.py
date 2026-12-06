import time
from collections import defaultdict, deque

from app.core.errors import AppError
from app.schemas.common import ErrorCode


class SlidingWindowRateLimiter:
    """In-memory sliding-window rate limiter with bounded bucket eviction."""

    def __init__(self, window_seconds: int = 3600, max_keys: int = 10_000) -> None:
        self.window_seconds = window_seconds
        self.max_keys = max_keys
        self._hits: dict[str, deque[float]] = defaultdict(deque)

    def _evict_if_needed(self, now: float) -> None:
        if len(self._hits) < self.max_keys:
            return
        cutoff = now - self.window_seconds
        stale = [k for k, dq in self._hits.items() if not dq or dq[-1] <= cutoff]
        for k in stale:
            self._hits.pop(k, None)
        while len(self._hits) >= self.max_keys:
            oldest_key = next(iter(self._hits))
            self._hits.pop(oldest_key, None)

    def check_and_record(self, key: str, limit: int) -> None:
        now = time.monotonic()
        cutoff = now - self.window_seconds
        if key not in self._hits:
            self._evict_if_needed(now)
        bucket = self._hits[key]

        while bucket and bucket[0] <= cutoff:
            bucket.popleft()

        if len(bucket) >= limit:
            oldest = bucket[0]
            retry_after = max(1, int(self.window_seconds - (now - oldest)))
            raise AppError(
                status_code=429,
                code=ErrorCode.RATE_LIMITED,
                message="Rate limit exceeded. Please wait before submitting another scan.",
                retry_after_seconds=retry_after,
            )

        bucket.append(now)

    def reset(self) -> None:
        self._hits.clear()


rate_limiter = SlidingWindowRateLimiter(window_seconds=3600)
