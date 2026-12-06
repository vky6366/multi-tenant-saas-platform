import secrets
import threading
import time
from dataclasses import dataclass, field


@dataclass
class BFFSession:
    session_id: str
    sub: str
    cognito_username: str
    email: str
    user_id: str
    tenant_id: str
    role: str
    access_token: str
    expires_at: float
    refresh_token: str | None = None
    id_token: str | None = None
    mfa_enabled: bool | None = None
    auth_source: str = "password"
    created_at: float = field(default_factory=time.time)
    last_refreshed_at: float = 0.0
    lock: threading.Lock = field(default_factory=threading.Lock, repr=False)


class BFFSessionStore:
    """Thread-safe in-memory server-side session store for BFF cookies."""

    def __init__(self, ttl_seconds: int = 86400 * 7):
        self._ttl_seconds = ttl_seconds
        self._sessions: dict[str, BFFSession] = {}
        self._lock = threading.RLock()

    def create(
        self,
        *,
        sub: str,
        cognito_username: str,
        email: str,
        user_id: str,
        tenant_id: str,
        role: str,
        access_token: str,
        expires_at: float,
        refresh_token: str | None = None,
        id_token: str | None = None,
        mfa_enabled: bool | None = None,
        auth_source: str = "password",
    ) -> BFFSession:
        session_id = secrets.token_urlsafe(32)
        session = BFFSession(
            session_id=session_id,
            sub=sub,
            cognito_username=cognito_username,
            email=email,
            user_id=user_id,
            tenant_id=tenant_id,
            role=role,
            access_token=access_token,
            expires_at=expires_at,
            refresh_token=refresh_token,
            id_token=id_token,
            mfa_enabled=mfa_enabled,
            auth_source=auth_source,
        )
        with self._lock:
            self._purge_expired_locked()
            self._sessions[session_id] = session
        return session

    def get(self, session_id: str | None) -> BFFSession | None:
        if not session_id:
            return None
        with self._lock:
            session = self._sessions.get(session_id)
            if not session:
                return None
            if time.time() - session.created_at > self._ttl_seconds:
                self._sessions.pop(session_id, None)
                return None
            return session

    def update_tokens(
        self,
        session_id: str,
        *,
        access_token: str,
        expires_at: float,
        id_token: str | None = None,
        refresh_token: str | None = None,
    ) -> BFFSession | None:
        with self._lock:
            session = self._sessions.get(session_id)
            if not session:
                return None
            session.access_token = access_token
            session.expires_at = expires_at
            session.last_refreshed_at = time.time()
            if id_token is not None:
                session.id_token = id_token
            if refresh_token is not None:
                session.refresh_token = refresh_token
            return session

    def set_mfa_enabled(self, session_id: str, enabled: bool) -> None:
        with self._lock:
            session = self._sessions.get(session_id)
            if session:
                session.mfa_enabled = enabled

    def delete(self, session_id: str | None) -> BFFSession | None:
        if not session_id:
            return None
        with self._lock:
            return self._sessions.pop(session_id, None)

    def clear(self) -> None:
        with self._lock:
            self._sessions.clear()

    def _purge_expired_locked(self) -> None:
        now = time.time()
        expired = [
            sid
            for sid, sess in self._sessions.items()
            if now - sess.created_at > self._ttl_seconds
        ]
        for sid in expired:
            self._sessions.pop(sid, None)


@dataclass
class ChallengeRecord:
    challenge_id: str
    challenge_name: str
    username: str
    cognito_session: str
    flow: str
    created_at: float = field(default_factory=time.time)


class ChallengeStore:
    """Short-lived server-side store so Cognito challenge sessions stay off the DOM."""

    def __init__(self, ttl_seconds: int = 300):
        self._ttl_seconds = ttl_seconds
        self._challenges: dict[str, ChallengeRecord] = {}
        self._lock = threading.RLock()

    def create(
        self,
        *,
        challenge_name: str,
        username: str,
        cognito_session: str,
        flow: str,
    ) -> str:
        challenge_id = secrets.token_urlsafe(24)
        record = ChallengeRecord(
            challenge_id=challenge_id,
            challenge_name=challenge_name,
            username=username,
            cognito_session=cognito_session,
            flow=flow,
        )
        with self._lock:
            self._purge_expired_locked()
            self._challenges[challenge_id] = record
        return challenge_id

    def pop(self, challenge_id: str | None) -> ChallengeRecord | None:
        if not challenge_id:
            return None
        with self._lock:
            self._purge_expired_locked()
            return self._challenges.pop(challenge_id, None)

    def clear(self) -> None:
        with self._lock:
            self._challenges.clear()

    def _purge_expired_locked(self) -> None:
        now = time.time()
        expired = [
            cid
            for cid, rec in self._challenges.items()
            if now - rec.created_at > self._ttl_seconds
        ]
        for cid in expired:
            self._challenges.pop(cid, None)


session_store = BFFSessionStore()
challenge_store = ChallengeStore()
