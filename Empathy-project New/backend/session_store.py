"""Login sessions stored in MongoDB, shared by all server workers.

Every database problem is raised as PyMongoError. Callers must treat that as
"cannot verify the session" and refuse the request; there is no fallback.
"""

import logging
import os
import secrets
from datetime import datetime, timedelta, timezone
from threading import Lock

from mongo_config import MONGODB_DATABASE, MONGODB_URI, get_mongo_client

logger = logging.getLogger(__name__)

SESSION_IDLE_TIMEOUT = timedelta(minutes=30)
# last_seen_at is written at most this often. A session can therefore time out
# up to one minute early, never late.
SESSION_TOUCH_INTERVAL = timedelta(seconds=60)

DEFAULT_ABSOLUTE_HOURS = 8
MAX_ABSOLUTE_HOURS = 24


class SessionInvalidError(Exception):
    """The session does not exist, was revoked, or has expired."""

    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code
        self.message = message


def int_from_env(name: str, default: int, minimum: int, maximum: int) -> int:
    """Read a whole number from the environment and keep it in a safe range."""
    raw = (os.getenv(name) or "").strip()
    if not raw:
        return default
    try:
        value = int(raw)
    except ValueError:
        logger.warning("%s is not a whole number. Using %s.", name, default)
        return default
    limited = min(max(value, minimum), maximum)
    if limited != value:
        logger.warning("%s must be between %s and %s. Using %s.", name, minimum, maximum, limited)
    return limited


SESSION_ABSOLUTE_TIMEOUT = timedelta(
    hours=int_from_env("SESSION_ABSOLUTE_HOURS", DEFAULT_ABSOLUTE_HOURS, 1, MAX_ABSOLUTE_HOURS)
)


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _as_utc(value) -> datetime:
    """PyMongo returns datetimes without a timezone; they are always UTC."""
    if not isinstance(value, datetime):
        raise SessionInvalidError("session_invalid", "Invalid session. Please log in again.")
    return value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value


class SessionStore:
    def __init__(self, collection=None):
        # A collection can be passed in by tests.
        self._collection = collection
        self._indexes_ready = collection is not None
        self._index_lock = Lock()

    @property
    def sessions(self):
        if self._collection is not None:
            return self._collection
        collection = get_mongo_client(MONGODB_URI)[MONGODB_DATABASE]["sessions"]
        if not self._indexes_ready:
            with self._index_lock:
                if not self._indexes_ready:
                    self.ensure_indexes(collection)
                    self._indexes_ready = True
        return collection

    @staticmethod
    def ensure_indexes(collection) -> None:
        collection.create_index([("session_id", 1)], unique=True, name="uq_sessions_session_id")
        # Cleanup only. MongoDB deletes expired documents with a delay, so
        # validate() always checks expires_at itself.
        collection.create_index([("expires_at", 1)], expireAfterSeconds=0, name="idx_sessions_ttl")

    def create(self, user_id: str) -> dict:
        now = utc_now()
        session = {
            "session_id": secrets.token_urlsafe(32),
            "user_id": str(user_id),
            "created_at": now,
            "last_seen_at": now,
            "expires_at": now + SESSION_ABSOLUTE_TIMEOUT,
            "revoked": False,
        }
        self.sessions.insert_one(dict(session))
        return session

    def validate(self, session_id: str, user_id: str) -> dict:
        """Return the active session, or raise SessionInvalidError."""
        session = self.sessions.find_one({"session_id": session_id})
        if session is None or session.get("user_id") != user_id:
            raise SessionInvalidError("session_invalid", "Invalid session. Please log in again.")
        # Anything except an explicit False counts as revoked.
        if session.get("revoked") is not False:
            raise SessionInvalidError(
                "session_revoked", "Your session has been revoked. Please log in again."
            )
        now = utc_now()
        if now >= _as_utc(session.get("expires_at")):
            raise SessionInvalidError(
                "session_expired", "Your session has expired. Please log in again."
            )
        if now - _as_utc(session.get("last_seen_at")) >= SESSION_IDLE_TIMEOUT:
            raise SessionInvalidError(
                "session_idle_timeout",
                "Your session has expired due to inactivity. Please log in again.",
            )
        return session

    def touch(self, session: dict) -> None:
        """Record activity, at most once per SESSION_TOUCH_INTERVAL."""
        now = utc_now()
        if now - _as_utc(session.get("last_seen_at")) < SESSION_TOUCH_INTERVAL:
            return
        # The filter means parallel requests cause one write, and a session
        # that was revoked in the meantime is left alone.
        self.sessions.update_one(
            {
                "session_id": session["session_id"],
                "revoked": False,
                "last_seen_at": {"$lte": now - SESSION_TOUCH_INTERVAL},
            },
            {"$set": {"last_seen_at": now}},
        )

    def revoke(self, session_id: str, user_id: str) -> bool:
        result = self.sessions.update_one(
            {"session_id": session_id, "user_id": user_id},
            {"$set": {"revoked": True}},
        )
        return result.matched_count > 0


_session_store = None


def get_session_store() -> SessionStore:
    global _session_store
    if _session_store is None:
        _session_store = SessionStore()
    return _session_store
