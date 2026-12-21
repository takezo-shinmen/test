"""
In-memory sessions. A session holds the user's UNWRAPPED private keys so the
server can decrypt/sign on their behalf while they are logged in. Keys are
dropped on logout, expiry or restart. (Single-process only; use Redis for more.)
"""
import secrets
import threading
import time
from collections import defaultdict, deque
from dataclasses import dataclass


@dataclass
class Session:
    email: str
    kem_priv: bytes
    dsa_priv: bytes
    expires: float


class SessionStore:
    def __init__(self, ttl: int):
        self.ttl = ttl
        self._s: dict[str, Session] = {}
        self._lock = threading.Lock()

    def create(self, email: str, kem_priv: bytes, dsa_priv: bytes) -> str:
        token = secrets.token_urlsafe(32)
        with self._lock:
            self._purge()
            self._s[token] = Session(email, kem_priv, dsa_priv, time.time() + self.ttl)
        return token

    def get(self, token: str) -> Session | None:
        with self._lock:
            s = self._s.get(token)
            if not s:
                return None
            if s.expires < time.time():
                del self._s[token]
                return None
            s.expires = time.time() + self.ttl   # sliding expiry
            return s

    def delete(self, token: str) -> None:
        with self._lock:
            self._s.pop(token, None)

    def delete_user(self, email: str) -> None:
        with self._lock:
            for t in [t for t, s in self._s.items() if s.email == email]:
                del self._s[t]

    def _purge(self) -> None:
        now = time.time()
        for t in [t for t, s in self._s.items() if s.expires < now]:
            del self._s[t]


class RateLimiter:
    def __init__(self):
        self._hits: dict[str, deque] = defaultdict(deque)
        self._lock = threading.Lock()

    def blocked(self, key: str, limit: int, window: int) -> bool:
        now = time.time()
        with self._lock:
            q = self._hits[key]
            while q and q[0] < now - window:
                q.popleft()
            return len(q) >= limit

    def hit(self, key: str) -> None:
        with self._lock:
            self._hits[key].append(time.time())

    def reset(self, key: str) -> None:
        with self._lock:
            self._hits.pop(key, None)
