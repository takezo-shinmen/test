"""Rate limiting: Redis in production, in-process sliding window for tests/dev.

Set QMAIL_REDIS_URL (e.g. redis://redis:6379/0) so limits are shared by every
server worker/process.  With no URL an in-memory limiter is used, which only
protects a single process and is intended for tests and local development.
"""
from __future__ import annotations

import threading
import time
from collections import defaultdict, deque

try:  # pragma: no cover - import availability
    import redis.asyncio as aioredis
except Exception:  # pragma: no cover
    aioredis = None


class RateLimiter:
    def __init__(self, redis_url: str = ""):
        self.redis_url = redis_url
        self._redis = None
        self._memory: dict[str, deque] = defaultdict(deque)
        self._lock = threading.Lock()
        if redis_url and aioredis is not None:
            self._redis = aioredis.from_url(redis_url, decode_responses=True)

    async def allow(self, key: str, limit: int, window: int) -> bool:
        """Count one attempt; False once `limit` attempts happened inside `window` seconds."""
        if self._redis is not None:
            full = f"qmail:rl:{key}:{window}"
            try:
                pipe = self._redis.pipeline()
                pipe.incr(full)
                pipe.expire(full, window)
                count, _ = await pipe.execute()
                return int(count) <= limit
            except Exception:
                # Redis outage: fall back to the local limiter rather than allowing
                # unlimited traffic; document that Redis is needed for cluster-wide limits.
                pass
        now = time.time()
        with self._lock:
            q = self._memory[key]
            while q and q[0] < now - window:
                q.popleft()
            if len(q) >= limit:
                return False
            q.append(now)
            return True

    async def reset(self) -> None:
        with self._lock:
            self._memory.clear()
        if self._redis is not None:
            try:
                await self._redis.flushdb()
            except Exception:
                pass

    async def close(self) -> None:
        if self._redis is not None:
            try:
                await self._redis.aclose()
            except Exception:
                pass
