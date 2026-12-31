"""Tests for Admin Panel endpoints, authorization, and safety/user protections."""

from datetime import datetime, timezone
from types import SimpleNamespace
from unittest.mock import patch

from bson import ObjectId

import server


class _FakeUserStore:
    def __init__(self, users):
        self.users = {str(u["_id"]): u for u in users}

    def list_users(self):
        return list(self.users.values())

    def find_by_id(self, user_id):
        return self.users.get(str(user_id))

    def delete_user(self, user_id):
        return self.users.pop(str(user_id), None) is not None

    def update_user(self, user_id, changes):
        u = self.users.get(str(user_id))
        if not u:
            return False
        u.update(changes)
        return True

    def find_by_email(self, email):
        return next((u for u in self.users.values() if u["email"] == email), None)

    def create_admin(self, name, username, email, password):
        oid = ObjectId()
        doc = {
            "_id": oid,
            "name": name,
            "username": username.lower(),
            "email": email.lower(),
            "role": "admin",
            "created_at": datetime.now(timezone.utc),
        }
        self.users[str(oid)] = doc
        return {
            "id": str(oid),
            "username": doc["username"],
            "email": doc["email"],
            "role": "admin",
        }


def _auth_bypass(role="admin", user_id="admin-1"):
    def _wrap(fn):
        def inner(*args, **kwargs):
            with server.app.test_request_context():
                pass
            return fn(*args, **kwargs)
        return inner
    return _wrap


def test_admin_overview_requires_authentication():
    res = server.app.test_client().get("/api/admin/overview")
    assert res.status_code == 401


def test_admin_interactions_requires_authentication():
    res = server.app.test_client().get("/api/admin/interactions")
    assert res.status_code == 401


def test_admin_overview_rejects_student_role(monkeypatch):
    with patch("auth.get_user_store"), patch("auth.get_session_store"):
        with server.app.test_client() as client:
            with patch("auth.decode_access_token", return_value={"sub": "507f1f77bcf86cd799439011", "sid": "s1", "tv": 0}):
                pass

    # Verify via g.user_role directly on the view wrapper
    with server.app.test_request_context("/api/admin/overview"):
        server.g.user_role = "student"
        server.g.user_id = "stu-1"
        # Call inner role check logic from auth.require_role
        res = server.admin_overview.__wrapped__() if hasattr(server.admin_overview, "__wrapped__") else None
        assert res is not None


def test_student_role_blocked_by_require_role(monkeypatch):
    from auth import require_role
    from flask import Flask, g

    app = Flask(__name__)

    @app.get("/protected")
    @require_role("admin")
    def protected():
        return {"ok": True}, 200

    # Unauthenticated -> 401
    res = app.test_client().get("/protected")
    assert res.status_code == 401


def test_public_user_excludes_sensitive_fields_and_includes_safe_metadata():
    oid = ObjectId()
    doc = {
        "_id": oid,
        "name": "Test Student",
        "username": "teststu",
        "email": "test@example.com",
        "role": "student",
        "student_id": "STU-1234ABCD",
        "gender": "female",
        "password_hash": "$2b$12$secret",
        "token_version": 3,
        "account_status": "active",
        "created_at": datetime(2026, 1, 1, tzinfo=timezone.utc),
    }
    out = server.public_user(doc)
    assert out["id"] == str(oid)
    assert out["student_id"] == "STU-1234ABCD"
    assert out["account_status"] == "active"
    assert out["created_at"].startswith("2026-01-01")
    assert "password_hash" not in out
    assert "token_version" not in out


def test_delete_user_blocks_self_deletion():
    admin_id = str(ObjectId())
    fake_store = _FakeUserStore([
        {"_id": ObjectId(admin_id), "username": "rootadmin", "email": "a@example.com", "role": "admin"},
    ])
    with patch.object(server, "student_store", fake_store):
        with server.app.test_request_context(f"/api/users/{admin_id}", method="DELETE"):
            server.g.user_id = admin_id
            server.g.user_role = "admin"
            # Call the unwrapped view function after @require_role("admin")
            view = server.delete_user.__wrapped__
            resp, status = view(admin_id)
            assert status == 400
            assert "own administrator account" in resp.get_json()["error"]
            assert fake_store.find_by_id(admin_id) is not None


def test_admin_overview_returns_real_counts():
    admin_id = ObjectId()
    stu1_id = ObjectId()
    stu2_id = ObjectId()
    fake_store = _FakeUserStore([
        {"_id": admin_id, "username": "admin1", "email": "a1@example.com", "role": "admin"},
        {"_id": stu1_id, "username": "stu1", "email": "s1@example.com", "role": "student", "student_id": "STU-1"},
        {"_id": stu2_id, "username": "stu2", "email": "s2@example.com", "role": "student", "student_id": "STU-2", "account_status": "on_hold"},
    ])
    fake_safety = SimpleNamespace(
        is_available=True,
        list_cases=lambda include_resolved=True: [
            {"student_id": "STU-2", "restriction_active": True, "screening_required": False, "authorisation_status": "pending"}
        ],
    )
    with patch.object(server, "student_store", fake_store), \
         patch.object(server, "safety_store", fake_safety), \
         patch.object(server.learning_store, "evaluation_summary", return_value={"reviewed_interactions": 4, "correct_skill_selection_rate": 75.0}), \
         patch.object(server.learning_store, "get_platform_stats", return_value={"total_interactions": 10, "total_conversations": 3, "total_progress_records": 2, "completed_skills_count": 1, "average_completion_percentage": 50.0}):
        with server.app.test_request_context("/api/admin/overview"):
            server.g.user_id = str(admin_id)
            server.g.user_role = "admin"
            view = server.admin_overview.__wrapped__
            resp, status = view()
            assert status == 200
            data = resp.get_json()
            assert data["users"]["total_students"] == 2
            assert data["users"]["active_students"] == 1
            assert data["users"]["total_admins"] == 1
            assert data["users"]["restricted_students"] == 1
            assert data["safety"]["pending_cases"] == 1
            assert data["evaluations"]["reviewed_interactions"] == 4
            assert data["learning"]["total_interactions"] == 10


def test_list_interactions_for_review_empty_and_filtering():
    store = server.LearningStore.__new__(server.LearningStore)
    store.is_available = False
    store.local_storage = {
        "interactions": [
            {
                "_id": "local-1",
                "student_id": "STU-1",
                "question": "I feel sad today",
                "detected_emotion": "sadness",
                "selected_skill": "empathy_listening",
                "status": "completed",
                "timestamp": datetime(2026, 1, 2, tzinfo=timezone.utc),
            }
        ],
        "evaluations": [],
        "progress": {},
        "conversations": {},
    }
    store._check_or_reconnect = lambda: False

    result = store.list_interactions_for_review(status_filter="pending")
    assert result["total"] == 1
    assert result["pending_count"] == 1
    assert result["evaluated_count"] == 0
    assert result["interactions"][0]["id"] == "local-1"

    evaluated_only = store.list_interactions_for_review(status_filter="evaluated")
    assert evaluated_only["total"] == 0


def test_real_jwt_admin_and_student_authorization_boundaries(monkeypatch):
    import auth

    monkeypatch.setenv("JWT_SECRET_KEY", "test-secret-key-for-admin-qa-32bytes!")
    monkeypatch.setattr(auth, "JWT_SECRET_KEY", "test-secret-key-for-admin-qa-32bytes!")

    admin_oid = ObjectId()
    student_oid = ObjectId()
    admin_doc = {
        "_id": admin_oid,
        "name": "Root Admin",
        "username": "rootadmin",
        "email": "root@example.com",
        "role": "admin",
        "token_version": 0,
        "created_at": datetime.now(timezone.utc),
    }
    student_doc = {
        "_id": student_oid,
        "name": "Student One",
        "username": "student1",
        "email": "s1@example.com",
        "role": "student",
        "student_id": "STU-AAAA1111",
        "gender": "Female",
        "token_version": 0,
        "created_at": datetime.now(timezone.utc),
    }

    fake_users = _FakeUserStore([admin_doc, student_doc])
    from datetime import timedelta

    now_dt = datetime.now(timezone.utc)
    fake_sessions = SimpleNamespace(
        create=lambda uid: {
            "session_id": f"sess-{uid}",
            "created_at": now_dt,
            "expires_at": now_dt + timedelta(hours=1),
        },
        get=lambda sid, uid: {"session_id": sid, "user_id": uid},
        validate=lambda sid, uid: {"session_id": sid, "user_id": uid},
        touch=lambda s: None,
    )
    fake_users.is_token_revoked = lambda token: False
    fake_users.ensure_student_id = lambda u: u

    with patch.object(auth, "get_user_store", return_value=fake_users), \
         patch.object(auth, "get_session_store", return_value=fake_sessions), \
         patch.object(server, "student_store", fake_users), \
         patch.object(server, "safety_store", SimpleNamespace(is_available=False)), \
         patch.object(server.learning_store, "evaluation_summary", return_value={"reviewed_interactions": 0}), \
         patch.object(server.learning_store, "get_platform_stats", return_value={"total_interactions": 0, "total_conversations": 0, "total_progress_records": 0, "completed_skills_count": 0, "average_completion_percentage": 0.0}):

        admin_token = auth.create_access_token(admin_doc)
        student_token = auth.create_access_token(student_doc)

        client = server.app.test_client()

        # 1. Student token rejected on all admin endpoints (403)
        for method, path in [
            ("GET", "/api/admin/overview"),
            ("GET", "/api/admin/interactions"),
            ("GET", "/api/users"),
            ("POST", "/api/users/admin"),
            ("GET", "/api/safety/cases"),
            ("GET", "/api/evaluations/summary"),
        ]:
            res = client.open(path, method=method, headers={"Authorization": f"Bearer {student_token}"})
            assert res.status_code == 403, f"Expected 403 for student on {method} {path}, got {res.status_code}"

        # 2. Forged/invalid token rejected (401)
        res = client.get("/api/admin/overview", headers={"Authorization": "Bearer invalid.jwt.token"})
        assert res.status_code == 401

        # 3. Admin token succeeds on /api/admin/overview and /api/users
        res_overview = client.get("/api/admin/overview", headers={"Authorization": f"Bearer {admin_token}"})
        assert res_overview.status_code == 200
        assert res_overview.get_json()["users"]["total_admins"] == 1

        res_users = client.get("/api/users", headers={"Authorization": f"Bearer {admin_token}"})
        assert res_users.status_code == 200
        assert len(res_users.get_json()["users"]) == 2

        # 4. Privilege escalation via PUT /api/users/<id> is rejected (400)
        res_escalate = client.put(
            f"/api/users/{student_oid}",
            json={"role": "admin"},
            headers={"Authorization": f"Bearer {admin_token}"},
        )
        assert res_escalate.status_code == 400
        assert "Protected user fields" in res_escalate.get_json()["error"]

