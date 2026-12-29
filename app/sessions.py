"""Server xotirasidagi sessiyalar va login urinishlari cheklovi."""
import secrets
import threading
import time
from dataclasses import dataclass, field


@dataclass
class Session:
    username: str
    display_name: str
    dn: str
    csrf: str = field(default_factory=lambda: secrets.token_urlsafe(32))
    created: float = field(default_factory=time.monotonic)
    last_seen: float = field(default_factory=time.monotonic)


class Sessions:
    def __init__(self, idle_seconds: int, max_seconds: int):
        self.idle, self.max = idle_seconds, max_seconds
        self._items: dict[str, Session] = {}
        self._lock = threading.Lock()

    def create(self, **kwargs) -> tuple[str, Session]:
        token, session = secrets.token_urlsafe(32), Session(**kwargs)
        with self._lock:
            self._items = {k: s for k, s in self._items.items() if self._alive(s)}
            self._items[token] = session
        return token, session

    def _alive(self, s: Session) -> bool:
        now = time.monotonic()
        return now - s.last_seen < self.idle and now - s.created < self.max

    def get(self, token: str | None) -> Session | None:
        with self._lock:
            session = self._items.get(token or "")
            if session is None:
                return None
            if not self._alive(session):
                del self._items[token]
                return None
            session.last_seen = time.monotonic()
            return session

    def drop(self, token: str | None) -> None:
        with self._lock:
            self._items.pop(token or "", None)


class LoginLimiter:
    """Ko'p xato urinishni to'xtatadi: AD akkaunti panel orqali bloklanib qolmasin."""

    WINDOW = 15 * 60

    def __init__(self, per_user: int, per_ip: int = 30):
        self.limits = {"user": per_user, "ip": per_ip}
        self._hits: dict[tuple[str, str], list[float]] = {}
        self._lock = threading.Lock()

    def reserve(self, user: str, ip: str) -> bool:
        """Urinishni oldindan hisoblaydi: parallel so'rovlar cheklovdan o'tib ketmaydi."""
        now = time.monotonic()
        keys = [("user", user.lower()), ("ip", ip)]
        with self._lock:
            self._hits = {k: live for k, v in self._hits.items()
                          if (live := [t for t in v if now - t < self.WINDOW])}
            if any(len(self._hits.get(k, [])) >= self.limits[k[0]] for k in keys):
                return False
            for k in keys:
                self._hits.setdefault(k, []).append(now)
            return True

    def success(self, user: str, ip: str) -> None:
        with self._lock:
            self._hits.pop(("user", user.lower()), None)
            if hits := self._hits.get(("ip", ip)):
                hits.pop()
