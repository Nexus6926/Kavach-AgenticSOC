"""The seeded demo admin must replace its published password before doing anything.

When authentication is on and the user store is empty, the backend seeds
``Admin`` / ``Admin@123``. That password is public, so by default
(``auth_seed_admin_must_change``) the account carries ``must_change_password``: the
server answers ``403 password_change_required`` on every other route until it is
changed, and the published password is refused as the new one.

The rest of the offline suite opts out in ``tests/conftest.py``; these tests set the
production default explicitly.
"""

from __future__ import annotations

from tests.test_oobe import _build_client, _login

_SEED = {"auth_enabled": True, "auth_jwt_secret": "seed-secret", "auth_seed_admin_must_change": True}
_NEW = "Fresh-Admin-Pass-2026!"


def _bearer(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def test_the_secure_default_is_on() -> None:
    from app.config import Secrets

    field = Secrets.model_fields["auth_seed_admin_must_change"]
    assert field.default is True


def test_seeded_admin_is_blocked_until_it_changes_the_public_password() -> None:
    with _build_client(**_SEED) as c:
        r = _login(c, "Admin", "Admin@123")
        assert r.status_code == 200, r.text
        body = r.json()
        assert body["user"]["must_change_password"] is True
        token = body["token"]

        blocked = c.get("/api/cases", headers=_bearer(token))
        assert blocked.status_code == 403
        assert "password_change_required" in blocked.text

        # Keeping the published password is not a change.
        same = c.post("/api/auth/change-password", headers=_bearer(token),
                      json={"current_password": "Admin@123", "new_password": "Admin@123"})
        assert same.status_code == 400
        assert "published default" in same.json()["detail"]
        assert c.get("/api/cases", headers=_bearer(token)).status_code == 403

        changed = c.post("/api/auth/change-password", headers=_bearer(token),
                         json={"current_password": "Admin@123", "new_password": _NEW})
        assert changed.status_code == 200, changed.text
        assert c.get("/api/cases", headers=_bearer(token)).status_code == 200

        # The published password no longer signs in; the new one does, with no change asked.
        assert _login(c, "Admin", "Admin@123").status_code == 401
        again = _login(c, "Admin", _NEW)
        assert again.status_code == 200 and again.json()["user"]["must_change_password"] is False


def test_the_operator_can_turn_the_forced_change_off_explicitly() -> None:
    with _build_client(**{**_SEED, "auth_seed_admin_must_change": False}) as c:
        r = _login(c, "Admin", "Admin@123")
        assert r.status_code == 200 and r.json()["user"]["must_change_password"] is False
        assert c.get("/api/cases", headers=_bearer(r.json()["token"])).status_code == 200
