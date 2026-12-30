from __future__ import annotations

import threading
import time

from config import app


class FixedWindowRateLimiter:
    """Best-effort local limits; production also needs proxy-level enforcement."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._buckets: dict[str, tuple[float, int, int]] = {}

    def allow(self, key: str, limit: int, window_seconds: int) -> bool:
        now = time.monotonic()
        with self._lock:
            bucket = self._buckets.get(key)
            if bucket is None or now - bucket[0] >= bucket[2]:
                self._buckets[key] = (now, 1, window_seconds)
                allowed = True
            elif bucket[1] >= limit:
                allowed = False
            else:
                self._buckets[key] = (bucket[0], bucket[1] + 1, bucket[2])
                allowed = True

            if len(self._buckets) > 10_000:
                self._buckets = {
                    bucket_key: value
                    for bucket_key, value in self._buckets.items()
                    if now - value[0] < value[2]
                }
            if len(self._buckets) > 10_000:
                stale_keys = sorted(
                    self._buckets,
                    key=lambda bucket_key: self._buckets[bucket_key][0],
                )[:len(self._buckets) - 8_000]
                for bucket_key in stale_keys:
                    del self._buckets[bucket_key]

            return allowed

    def reset(self) -> None:
        with self._lock:
            self._buckets.clear()


rate_limiter = FixedWindowRateLimiter()
diagnostic_semaphore = threading.BoundedSemaphore(
    value=app.config['MAX_CONCURRENT_DIAGNOSTICS'],
)

