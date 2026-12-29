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
    guid: str = ""
    role: str = "viewer"
    needs_totp: bool = False  # TOTP majburiy, lekin hali yoqilmagan: faqat yoqish sahifasi ochiladi
    new_secret: bytes = field(default=b"", repr=False)
    role_checked: float = field(default_factory=time.monotonic)
    csrf: str = field(default_factory=lambda: secrets.token_urlsafe(32))
    created: float = field(default_factory=time.monotonic)
    last_seen: float = field(default_factory=time.monotonic)


class Sessions:
    def __init__(self, idle_seconds: int, max_seconds: int):
        self._lock = threading.Lock()
        self.configure(idle_seconds, max_seconds)

    def configure(self, idle_seconds: int, max_seconds: int) -> None:
        """Yangi muddatlar. Hamma qayta kiradi, chunki admin guruhi ham o'zgargan bo'lishi mumkin."""
        with self._lock:
            self.idle, self.max = idle_seconds, max_seconds
            self._items: dict[str, Session] = {}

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

    def drop_user(self, guid: str) -> None:
        with self._lock:
            self._items = {k: s for k, s in self._items.items() if s.guid != guid}

    def drop(self, token: str | None) -> None:
        with self._lock:
            self._items.pop(token or "", None)


class LoginLimiter:
    """Ko'p xato urinishni to'xtatadi: AD akkaunti panel orqali bloklanib qolmasin."""

    WINDOW = 15 * 60

    def __init__(self, per_user: int):
        self.per_user = per_user
        self._hits: dict[tuple[str, str], list[float]] = {}
        self._lock = threading.Lock()

    def reserve(self, kind: str, name: str, limit: int | None = None) -> bool:
        """Urinishni oldindan hisoblaydi: parallel so'rovlar cheklovdan o'tib ketmaydi.

        kind "user" uchun kalit AD dagi login, "source" uchun IP yoki ilova.
        """
        now, key = time.monotonic(), (kind, name.lower())
        with self._lock:
            self._hits = {k: live for k, v in self._hits.items()
                          if (live := [t for t in v if now - t < self.WINDOW])}
            hits = self._hits.setdefault(key, [])
            if len(hits) >= (limit or self.per_user):
                return False
            hits.append(now)
            return True

    def forget(self, kind: str, name: str) -> None:
        with self._lock:
            self._hits.pop((kind, name.lower()), None)

    def success(self, user: str, source: str) -> None:
        with self._lock:
            self._hits.pop(("user", user.lower()), None)
            if hits := self._hits.get(("source", source.lower())):
                hits.pop()


class RateLimiter:
    """Har bir kalit uchun daqiqasiga cheklangan so'rov."""

    def __init__(self, per_minute: int):
        self.per_minute = per_minute
        self._windows: dict[str, tuple[int, int]] = {}
        self._lock = threading.Lock()

    def allow(self, key: str) -> bool:
        minute = int(time.monotonic() // 60)
        with self._lock:
            started, count = self._windows.get(key, (minute, 0))
            count = count + 1 if started == minute else 1
            self._windows[key] = (minute, count)
            return count <= self.per_minute
