"""Login sessions: validation, expiry, logout and token versions."""

import os
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch
from uuid import uuid4

import bcrypt
import jwt
import pytest
from bson import ObjectId
from pymongo import MongoClient
from pymongo.errors import PyMongoError

import auth
import server
import session_store
from session_store import SessionInvalidError, SessionStore

SECRET = "session-test-secret-with-more-than-32-characters"
PASSWORD = "Password123!"


class UsersCollection:
    """Applies the updates that UserStore.update_user sends to MongoDB."""

    def __init__(self, *users):
        self.documents = {user["_id"]: user for user in users}

    def find_one(self, query):
        document = next(
            (d for d in self.documents.values() if all(d.get(k) == v for k, v in query.items())),
            None,
        )
        return dict(document) if document else None

    def update_one(self, query, update):
        document = self.documents[query["_id"]]
        document.update(update["$set"])
        for key, amount in update.get("$inc", {}).items():
            document[key] = document.get(key, 0) + amount

        class Result:
            matched_count = modified_count = 1

        return Result


class UserStoreForTest(auth.UserStore):
    """The real UserStore logic on top of an in-memory collection."""

    def __init__(self, *users):
        self.is_available = True
        self.db = None
        self.users = UsersCollection(*users)


def make_user(name, **extra):
    return {
        "_id": ObjectId(),
        "student_id": f"STU-{name.upper()}",
        "username": name,
        "email": f"{name}@example.test",
        "role": "student",
        "password_hash": bcrypt.hashpw(PASSWORD.encode(), bcrypt.gensalt(4)).decode(),
        **extra,
    }


@pytest.fixture
def ana():
    return make_user("ana")


@pytest.fixture
def ben():
    return make_user("ben")


@pytest.fixture
def users(monkeypatch, ana, ben):
    store = UserStoreForTest(ana, ben)
    monkeypatch.setattr(auth, "JWT_SECRET_KEY", SECRET)
    monkeypatch.setattr(auth, "get_user_store", lambda: store)
    monkeypatch.setattr(server, "student_store", store)
    return store


@pytest.fixture
def client(users):
    return server.app.test_client()


def login(client, username="ana", password=PASSWORD):
    response = client.post("/api/auth/login", json={"username": username, "password": password})
    assert response.status_code == 200, response.get_json()
    return response.get_json()["access_token"]


def me(client, token):
    return client.get("/api/auth/me", headers={"Authorization": f"Bearer {token}"})


def claims_of(token):
    return jwt.decode(token, SECRET, algorithms=["HS256"])


def sign(claims, secret=SECRET, algorithm="HS256"):
    return jwt.encode(claims, secret, algorithm=algorithm)


def assert_rejected(response, code, status=401):
    assert (response.status_code, response.get_json()["code"]) == (status, code)


# --- Login and token contents -------------------------------------------------


def test_login_creates_a_session_and_gives_access(client, session_collection, ana):
    token = login(client)
    claims = claims_of(token)
    session = session_collection.documents[claims["sid"]]

    assert set(session) == {
        "session_id", "user_id", "created_at", "last_seen_at", "expires_at", "revoked",
    }
    assert session["user_id"] == claims["sub"] == str(ana["_id"])
    assert session["revoked"] is False
    assert claims["tv"] == 0
    assert 15 * 60 <= claims["exp"] - claims["iat"] <= 30 * 60
    assert me(client, token).status_code == 200


def test_each_login_has_its_own_session(client):
    assert claims_of(login(client))["sid"] != claims_of(login(client))["sid"]


# --- Invalid tokens -----------------------------------------------------------


def test_forged_tokens_are_rejected(client):
    claims = claims_of(login(client))
    head, _, signature = login(client).split(".")
    other_body = sign({**claims, "role": "admin"}).split(".")[1]

    for token in (
        "not-a-token",
        sign(claims, secret="another-secret-with-more-than-32-characters"),
        sign(claims, secret="", algorithm="none"),
        f"{head}.{other_body}.{signature}",
    ):
        assert_rejected(me(client, token), "invalid_token")
    assert_rejected(client.get("/api/auth/me"), "auth_required")


@pytest.mark.parametrize("claim", ["sub", "sid", "tv", "jti", "iat", "exp"])
def test_every_claim_is_required(client, claim):
    claims = claims_of(login(client))
    del claims[claim]
    assert_rejected(me(client, sign(claims)), "invalid_token")


@pytest.mark.parametrize(
    "change",
    [{"sid": ""}, {"sid": {"$ne": None}}, {"sub": 5}, {"tv": "0"}, {"tv": True}, {"tv": -1}],
)
def test_malformed_claims_are_rejected(client, change):
    claims = claims_of(login(client))
    assert_rejected(me(client, sign({**claims, **change})), "invalid_token")


def test_expired_token_is_rejected(client):
    claims = claims_of(login(client))
    past = datetime.now(timezone.utc) - timedelta(seconds=5)
    assert_rejected(me(client, sign({**claims, "exp": past})), "token_expired")


def test_session_of_another_user_is_rejected(client):
    ana_claims, ben_claims = claims_of(login(client)), claims_of(login(client, "ben"))
    token = sign({**ana_claims, "sid": ben_claims["sid"]})
    assert_rejected(me(client, token), "session_invalid")


# --- Session state ------------------------------------------------------------


def test_missing_and_revoked_sessions_are_rejected(client, session_collection):
    token = login(client)
    session = session_collection.documents[claims_of(token)["sid"]]
    session["revoked"] = True
    assert_rejected(me(client, token), "session_revoked")
    session_collection.documents.clear()
    assert_rejected(me(client, token), "session_invalid")


@pytest.mark.parametrize("idle_minutes,allowed", [(29, True), (30, False), (31, False)])
def test_idle_timeout_is_30_minutes(client, session_collection, idle_minutes, allowed):
    token = login(client)
    session = session_collection.documents[claims_of(token)["sid"]]
    session["last_seen_at"] = datetime.now(timezone.utc) - timedelta(minutes=idle_minutes)
    response = me(client, token)
    if allowed:
        assert response.status_code == 200
    else:
        assert_rejected(response, "session_idle_timeout")


def test_absolute_expiry_applies_to_an_active_session(client, session_collection):
    token = login(client)
    session = session_collection.documents[claims_of(token)["sid"]]
    session["expires_at"] = datetime.now(timezone.utc)
    assert_rejected(me(client, token), "session_expired")


def test_token_never_outlives_its_session(client, monkeypatch):
    monkeypatch.setattr(session_store, "SESSION_ABSOLUTE_TIMEOUT", timedelta(minutes=5))
    claims = claims_of(login(client))
    assert claims["exp"] - claims["iat"] <= 5 * 60


def test_last_seen_is_written_at_most_once_a_minute(client, session_collection):
    token = login(client)
    session = session_collection.documents[claims_of(token)["sid"]]
    for _ in range(5):
        assert me(client, token).status_code == 200
    assert session_collection.writes == 0

    session["last_seen_at"] -= timedelta(minutes=2)
    for _ in range(5):
        assert me(client, token).status_code == 200
    assert session_collection.writes == 1
    assert datetime.now(timezone.utc) - session["last_seen_at"] < timedelta(seconds=10)


def test_refused_requests_do_not_keep_a_session_alive(client, users, ana, session_collection):
    token = login(client)
    session = session_collection.documents[claims_of(token)["sid"]]
    session["last_seen_at"] -= timedelta(minutes=2)
    users.update_user(str(ana["_id"]), {"account_status": "on_hold"})
    assert_rejected(me(client, token), "account_on_hold", 403)
    assert session_collection.writes == 0


# --- Logout -------------------------------------------------------------------


def test_logout_ends_only_the_current_session(client, session_collection):
    first, second = login(client), login(client)
    response = client.post("/api/auth/logout", headers={"Authorization": f"Bearer {first}"})
    assert response.status_code == 200
    assert session_collection.documents[claims_of(first)["sid"]]["revoked"] is True
    assert me(client, first).status_code == 401
    assert me(client, second).status_code == 200


def test_logout_with_a_forged_token_revokes_nothing(client, session_collection):
    claims = claims_of(login(client))
    forged = sign(claims, secret="another-secret-with-more-than-32-characters")
    client.post("/api/auth/logout", headers={"Authorization": f"Bearer {forged}"})
    assert session_collection.documents[claims["sid"]]["revoked"] is False


def test_logout_reports_when_it_could_not_be_saved(client):
    token = login(client)
    with patch.object(SessionStore, "revoke", side_effect=PyMongoError("down")):
        response = client.post("/api/auth/logout", headers={"Authorization": f"Bearer {token}"})
    assert response.status_code == 503


# --- Account changes ----------------------------------------------------------


def test_password_change_ends_all_earlier_sessions(client, users, ana):
    tokens = [login(client), login(client)]
    ben_token = login(client, "ben")
    new_hash = bcrypt.hashpw(b"NewPassword456!", bcrypt.gensalt(4)).decode()

    users.update_user(str(ana["_id"]), {"password_hash": new_hash})

    for token in tokens:
        assert_rejected(me(client, token), "token_version_changed")
    assert me(client, ben_token).status_code == 200
    assert me(client, login(client, password="NewPassword456!")).status_code == 200


def test_suspension_blocks_access_and_old_tokens_stay_invalid_after_it(client, users, ana):
    token = login(client)
    users.update_user(str(ana["_id"]), {"account_status": "on_hold"})
    assert_rejected(me(client, token), "account_on_hold", 403)
    assert client.post(
        "/api/auth/login", json={"username": "ana", "password": PASSWORD}
    ).status_code == 403

    users.update_user(str(ana["_id"]), {"account_status": "active"})
    assert_rejected(me(client, token), "token_version_changed")
    assert me(client, login(client)).status_code == 200


def test_editing_a_profile_does_not_sign_the_user_out(client):
    token = login(client)
    headers = {"Authorization": f"Bearer {token}"}
    assert client.put("/api/profile", headers=headers, json={"name": "Ana"}).status_code == 200
    assert client.put("/api/profile", headers=headers, json={"password_hash": "x"}).status_code == 400
    assert me(client, token).status_code == 200


def test_deleted_account_loses_access(client, users, ana):
    token = login(client)
    del users.users.documents[ana["_id"]]
    assert_rejected(me(client, token), "account_not_found")


# --- Database problems --------------------------------------------------------


@pytest.mark.parametrize("operation", ["validate", "touch"])
def test_database_failure_never_skips_validation(client, operation):
    token = login(client)
    with patch.object(SessionStore, operation, side_effect=PyMongoError("down")):
        assert_rejected(me(client, token), "auth_unavailable", 503)


def test_unreachable_database_refuses_login_and_access(client, monkeypatch):
    token = login(client)
    unreachable = MongoClient("mongodb://127.0.0.1:1", serverSelectionTimeoutMS=100)
    monkeypatch.setattr(session_store, "_session_store", SessionStore())
    monkeypatch.setattr(session_store, "get_mongo_client", lambda _uri: unreachable)
    assert_rejected(me(client, token), "auth_unavailable", 503)
    assert client.post(
        "/api/auth/login", json={"username": "ana", "password": PASSWORD}
    ).status_code == 503
    unreachable.close()


# --- Data isolation -----------------------------------------------------------


def test_client_supplied_student_id_is_ignored(client, ana):
    headers = {"Authorization": f"Bearer {login(client)}"}
    with patch.object(server, "learning_store") as store:
        store.list_conversations.return_value = []
        store.get_conversation.return_value = None
        client.get("/api/conversations?student_id=STU-BEN", headers=headers)
        response = client.get("/api/conversations/conv-of-ben?student_id=STU-BEN", headers=headers)
    store.list_conversations.assert_called_once_with(ana["student_id"])
    store.get_conversation.assert_called_once_with(ana["student_id"], "conv-of-ben")
    assert response.status_code == 404


# --- Configuration ------------------------------------------------------------


@pytest.mark.parametrize(
    "value,expected", [("", 30), ("20", 20), ("1440", 30), ("1", 15), ("soon", 30)]
)
def test_token_lifetime_stays_between_15_and_30_minutes(monkeypatch, value, expected):
    monkeypatch.setenv("ACCESS_TOKEN_EXPIRE_MINUTES", value)
    assert session_store.int_from_env("ACCESS_TOKEN_EXPIRE_MINUTES", 30, 15, 30) == expected


@pytest.mark.parametrize("changes,message", [
    ({"JWT_SECRET_KEY": ""}, "JWT_SECRET_KEY is not configured"),
    ({"FLASK_SECRET_KEY": "", "SECRET_KEY": ""}, "FLASK_SECRET_KEY is not configured"),
    ({"FLASK_SECRET_KEY": "too-short"}, "FLASK_SECRET_KEY must be at least 32"),
])
def test_production_does_not_start_without_valid_secrets(changes, message):
    env = {
        **os.environ,
        "FLASK_ENV": "production",
        "CORS_ALLOWED_ORIGINS": "https://app.example.test",
        "JWT_SECRET_KEY": "j" * 40,
        "FLASK_SECRET_KEY": "f" * 40,
        "MONGODB_URI": "mongodb://127.0.0.1:1",
        **changes,
    }
    result = subprocess.run(
        [sys.executable, "-c", "import server"],
        cwd=Path(server.__file__).parent, env=env, capture_output=True, text=True, timeout=120,
    )
    assert result.returncode != 0
    assert message in result.stderr


# --- Token refresh ------------------------------------------------------------


def test_refresh_issues_new_token_for_same_session(client, session_collection):
    first_token = login(client)
    first_claims = claims_of(first_token)
    # Simulate PyMongo returning a naive UTC datetime for expires_at.
    session = session_collection.documents[first_claims["sid"]]
    session["expires_at"] = session["expires_at"].replace(tzinfo=None)

    response = client.post("/api/auth/refresh", headers={"Authorization": f"Bearer {first_token}"})
    assert response.status_code == 200
    second_token = response.get_json()["access_token"]
    second_claims = claims_of(second_token)

    assert len(session_collection.documents) == 1
    assert second_claims["sid"] == first_claims["sid"]
    assert second_claims["sub"] == first_claims["sub"]
    assert second_claims["jti"] != first_claims["jti"]
    assert me(client, second_token).status_code == 200


def test_refresh_never_outlives_absolute_session_expiry(client, session_collection):
    token = login(client)
    session = session_collection.documents[claims_of(token)["sid"]]
    session["expires_at"] = datetime.now(timezone.utc) + timedelta(minutes=4)

    response = client.post("/api/auth/refresh", headers={"Authorization": f"Bearer {token}"})
    assert response.status_code == 200
    claims = claims_of(response.get_json()["access_token"])
    assert claims["exp"] - claims["iat"] <= 4 * 60


def test_refresh_rejects_idle_revoked_and_expired_sessions(client, session_collection):
    token = login(client)
    session = session_collection.documents[claims_of(token)["sid"]]

    session["last_seen_at"] = datetime.now(timezone.utc) - timedelta(minutes=30)
    assert_rejected(
        client.post("/api/auth/refresh", headers={"Authorization": f"Bearer {token}"}),
        "session_idle_timeout",
    )

    session["last_seen_at"] = datetime.now(timezone.utc)
    session["expires_at"] = datetime.now(timezone.utc)
    assert_rejected(
        client.post("/api/auth/refresh", headers={"Authorization": f"Bearer {token}"}),
        "session_expired",
    )

    session["expires_at"] = datetime.now(timezone.utc) + timedelta(hours=1)
    session["revoked"] = True
    assert_rejected(
        client.post("/api/auth/refresh", headers={"Authorization": f"Bearer {token}"}),
        "session_revoked",
    )


def test_multi_tab_refresh_does_not_revoke_other_tab_and_tracks_idle_consistently(client, session_collection):
    # Case 1: Two separate logins (two tabs, independent sessions for the same student)
    tab_a_token = login(client)
    tab_b_token = login(client)
    tab_a_sid = claims_of(tab_a_token)["sid"]
    tab_b_sid = claims_of(tab_b_token)["sid"]
    assert tab_a_sid != tab_b_sid

    refresh_resp = client.post("/api/auth/refresh", headers={"Authorization": f"Bearer {tab_a_token}"})
    assert refresh_resp.status_code == 200
    tab_a_refreshed = refresh_resp.get_json()["access_token"]

    # Tab B continues working with its existing token
    assert me(client, tab_b_token).status_code == 200
    assert me(client, tab_a_refreshed).status_code == 200

    # Idle timeout on Tab B is independent of Tab A's refresh
    session_collection.documents[tab_b_sid]["last_seen_at"] = datetime.now(timezone.utc) - timedelta(minutes=30)
    assert_rejected(me(client, tab_b_token), "session_idle_timeout")
    assert me(client, tab_a_refreshed).status_code == 200

    # Case 2: Duplicated tab sharing the same session (sid)
    shared_a = tab_a_refreshed
    shared_b = tab_a_token  # Earlier valid token from the same session before refresh
    assert claims_of(shared_a)["sid"] == claims_of(shared_b)["sid"]
    assert me(client, shared_b).status_code == 200

    # Activity on Tab A updates last_seen_at for the shared session
    session_collection.documents[tab_a_sid]["last_seen_at"] = datetime.now(timezone.utc) - timedelta(minutes=20)
    assert client.post("/api/auth/refresh", headers={"Authorization": f"Bearer {shared_a}"}).status_code == 200
    assert datetime.now(timezone.utc) - session_collection.documents[tab_a_sid]["last_seen_at"] < timedelta(seconds=10)
    assert me(client, shared_b).status_code == 200


def test_refresh_rate_limit_returns_429_without_revoking_session_and_recovers(client, session_collection, monkeypatch):
    import rate_limiter

    limiter = rate_limiter.MultiWorkerRateLimiter.__new__(rate_limiter.MultiWorkerRateLimiter)
    limiter.is_connected = False
    limiter.collection = None
    limiter._memory_store = {}
    limiter._connect = lambda: None
    monkeypatch.setattr(rate_limiter, "_rate_limiter", limiter)
    monkeypatch.setenv("RATELIMIT_ENABLED", "true")
    monkeypatch.setenv("RATELIMIT_REFRESH_LIMIT", "3")

    now = [1_700_000_000]
    monkeypatch.setattr(rate_limiter.time, "time", lambda: now[0])

    token = login(client)
    sid = claims_of(token)["sid"]

    # First 3 refresh requests within the 60s window succeed
    for _ in range(3):
        resp = client.post("/api/auth/refresh", headers={"Authorization": f"Bearer {token}"})
        assert resp.status_code == 200

    # 4th request is rate-limited with 429 and Retry-After
    limited = client.post("/api/auth/refresh", headers={"Authorization": f"Bearer {token}"})
    assert limited.status_code == 429
    assert limited.get_json()["retry_after"] > 0
    assert "Retry-After" in limited.headers

    # Session is NOT revoked and still works for normal API requests
    assert session_collection.documents[sid]["revoked"] is False
    assert me(client, token).status_code == 200

    # After the 60s rate-limit window expires, refresh succeeds again
    now[0] += 61
    recovered = client.post("/api/auth/refresh", headers={"Authorization": f"Bearer {token}"})
    assert recovered.status_code == 200


# --- Real MongoDB (set TEST_MONGODB_URI to a disposable server to run) ----------


@pytest.fixture
def mongo_sessions():
    uri = os.getenv("TEST_MONGODB_URI")
    if not uri:
        pytest.skip("TEST_MONGODB_URI is not set")
    client = MongoClient(uri, serverSelectionTimeoutMS=2000)
    name = f"empathy_session_test_{uuid4().hex[:8]}"
    collection = client[name]["sessions"]
    SessionStore.ensure_indexes(collection)
    try:
        yield collection
    finally:
        client.drop_database(name)
        client.close()


def test_real_mongodb_sessions_are_shared_between_workers(mongo_sessions):
    worker_1, worker_2 = SessionStore(mongo_sessions), SessionStore(mongo_sessions)
    session = worker_1.create("user-1")
    sid = session["session_id"]
    assert worker_2.validate(sid, "user-1")["session_id"] == sid

    old = datetime.now(timezone.utc) - timedelta(minutes=2)
    mongo_sessions.update_one({"session_id": sid}, {"$set": {"last_seen_at": old}})
    worker_2.touch(worker_2.validate(sid, "user-1"))
    seen = worker_1.validate(sid, "user-1")["last_seen_at"].replace(tzinfo=timezone.utc)
    assert seen > old + timedelta(minutes=1)

    assert worker_1.revoke(sid, "someone-else") is False
    assert worker_1.revoke(sid, "user-1") is True
    with pytest.raises(SessionInvalidError) as error:
        worker_2.validate(sid, "user-1")
    assert error.value.code == "session_revoked"


def test_real_mongodb_indexes(mongo_sessions):
    indexes = mongo_sessions.index_information()
    assert indexes["uq_sessions_session_id"]["unique"] is True
    assert indexes["idx_sessions_ttl"]["expireAfterSeconds"] == 0
    assert dict(indexes["idx_sessions_ttl"]["key"]) == {"expires_at": 1}
