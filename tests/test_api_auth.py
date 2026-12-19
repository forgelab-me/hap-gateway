import pytest
from fastapi.testclient import TestClient

from hap_gateway import auth
from hap_gateway.api import create_app
from hap_gateway.auth import AuthStore

BOOT = "bootstrap-token-for-tests"
BOOT_H = {"Authorization": f"Bearer {BOOT}"}
PW = "correct horse battery"
CHAR = "/v1/pairings/ecobee/accessories/1/characteristics/20"
CSRF = {"X-Requested-With": "hap-gateway"}


@pytest.fixture(autouse=True)
def cheap_scrypt(monkeypatch):
    monkeypatch.setattr(auth, "SCRYPT_N", 2**4)


@pytest.fixture
def store():
    s = AuthStore(":memory:")
    yield s
    s.close()


@pytest.fixture
def app(gateway, store):
    return create_app(gateway, BOOT, auth=store)


@pytest.fixture
def make_client(app):
    """Independent clients, each with its own cookie jar (= its own browser)."""
    return lambda: TestClient(app)


@pytest.fixture
def admin(make_client):
    c = make_client()
    r = c.post("/v1/auth/setup", json={"token": BOOT, "username": "root", "password": PW})
    assert r.status_code == 201
    c.headers.update(CSRF)
    return c


def login(make_client, username, password=PW):
    c = make_client()
    r = c.post("/v1/auth/login", json={"username": username, "password": password})
    assert r.status_code == 200, r.text
    c.headers.update(CSRF)
    return c


def add_user(admin, username, role):
    r = admin.post("/v1/users", json={"username": username, "password": PW, "role": role})
    assert r.status_code == 201, r.text
    return r.json()


def new_key(admin, **body):
    body.setdefault("name", "k")
    body.setdefault("scopes", ["accessories:read"])
    r = admin.post("/v1/keys", json=body)
    assert r.status_code == 201, r.text
    return r.json()


def key_headers(secret):
    return {"Authorization": f"Bearer {secret}"}


# ------------------------------------------------------------------------------- first-run setup


def test_status_reports_setup_until_an_account_exists(make_client):
    c = make_client()
    assert c.get("/v1/auth/status").json()["setup_required"] is True
    c.post("/v1/auth/setup", json={"token": BOOT, "username": "root", "password": PW})
    assert c.get("/v1/auth/status").json()["setup_required"] is False


def test_setup_needs_the_bootstrap_token(make_client):
    r = make_client().post("/v1/auth/setup", json={"token": "wrong", "username": "root", "password": PW})
    assert r.status_code == 401 and r.json()["error"]["code"] == "invalid_credentials"


def test_setup_creates_admin_signs_in_and_sets_a_hardened_cookie(make_client):
    c = make_client()
    r = c.post("/v1/auth/setup", json={"token": BOOT, "username": "Root", "password": PW})
    assert r.status_code == 201 and r.json()["username"] == "root" and r.json()["role"] == "admin"
    cookie = r.headers["set-cookie"].lower()
    assert "httponly" in cookie and "samesite=strict" in cookie and "path=/" in cookie
    assert c.get("/v1/auth/me").json()["role"] == "admin"


def test_setup_works_once_only_and_enforces_password_policy(make_client):
    weak = make_client().post("/v1/auth/setup", json={"token": BOOT, "username": "root", "password": "short"})
    assert weak.status_code == 400
    ok = make_client().post("/v1/auth/setup", json={"token": BOOT, "username": "root", "password": PW})
    assert ok.status_code == 201
    again = make_client().post("/v1/auth/setup", json={"token": BOOT, "username": "evil", "password": PW})
    assert again.status_code == 409


# --------------------------------------------------------------------------------- sign in / out


def test_login_logout_and_session_cookie(admin, make_client):
    add_user(admin, "alice", "operator")
    c = login(make_client, "ALICE")
    me = c.get("/v1/auth/me").json()
    assert me["kind"] == "user" and me["name"] == "alice" and "accessories:write" in me["scopes"]
    assert c.post("/v1/auth/logout").status_code == 204
    assert c.get("/v1/auth/me").status_code == 401


@pytest.mark.parametrize("body", [{"username": "alice", "password": "wrong password!"}, {"username": "ghost", "password": PW}])
def test_bad_login_is_a_uniform_401(admin, make_client, body):
    add_user(admin, "alice", "operator")
    r = make_client().post("/v1/auth/login", json=body)
    assert r.status_code == 401 and r.json()["error"] == {"code": "invalid_credentials", "message": "invalid username or password"}


def test_login_is_rate_limited_per_username(admin, make_client):
    add_user(admin, "alice", "operator")
    c = make_client()
    codes = [c.post("/v1/auth/login", json={"username": "alice", "password": "nope nope nope"}).status_code for _ in range(6)]
    assert codes == [401] * 5 + [429]
    # even the right password is refused while locked out
    assert c.post("/v1/auth/login", json={"username": "alice", "password": PW}).status_code == 429


def test_cookie_requests_that_change_state_need_the_csrf_header(admin, make_client):
    add_user(admin, "alice", "operator")
    c = make_client()  # no default header
    c.post("/v1/auth/login", json={"username": "alice", "password": PW})
    assert c.get("/v1/accessories").status_code == 200  # reads do not need it
    r = c.put(CHAR, json={"value": 22.5})
    assert r.status_code == 403 and "x-requested-with" in r.json()["error"]["message"].lower()
    assert c.put(CHAR, json={"value": 22.5}, headers=CSRF).status_code == 200


def test_bearer_requests_do_not_need_the_csrf_header(app):
    c = TestClient(app)
    assert c.put(CHAR, json={"value": 22.5}, headers=BOOT_H).status_code == 200


def test_a_bad_bearer_is_401_even_with_a_valid_cookie(admin):
    assert admin.get("/v1/auth/me", headers={"Authorization": "Bearer hapgw_deadbeef_nope"}).status_code == 401


# ------------------------------------------------------------------------------------- roles


def test_roles_gate_the_api(admin, make_client):
    add_user(admin, "viewer", "viewer")
    add_user(admin, "oper", "operator")
    viewer, oper = login(make_client, "viewer"), login(make_client, "oper")
    assert viewer.get("/v1/accessories").status_code == 200
    assert viewer.put(CHAR, json={"value": 22.5}).status_code == 403
    assert oper.put(CHAR, json={"value": 22.5}).status_code == 200
    pair = {"device_id": "11:22:33:44:55:66", "setup_code": "12345678", "alias": "x"}
    assert oper.post("/v1/pairings", json=pair).status_code == 403  # needs pairings:manage
    assert oper.delete("/v1/pairings/ecobee").status_code == 403
    for c in (viewer, oper):
        assert c.get("/v1/users").status_code == 403 and c.get("/v1/keys").status_code == 403
    assert admin.get("/v1/users").status_code == 200


def test_forbidden_message_names_the_missing_scope(admin, make_client):
    add_user(admin, "viewer", "viewer")
    r = login(make_client, "viewer").put(CHAR, json={"value": 22.5})
    assert r.status_code == 403 and "accessories:write" in r.json()["error"]["message"]


# ----------------------------------------------------------------------------------- API keys


def test_key_lifecycle_secret_shown_once(admin, app):
    created = new_key(admin, name="orbitmesh", scopes=["accessories:read", "accessories:write"])
    secret = created["key"]
    assert secret.startswith("hapgw_") and created["status"] == "active" and created["prefix"].startswith("hapgw_")
    listed = admin.get("/v1/keys").json()
    assert listed[0]["id"] == created["id"] and secret not in str(listed) and "key" not in listed[0]
    c = TestClient(app)
    assert c.get("/v1/accessories", headers=key_headers(secret)).status_code == 200
    assert c.put(CHAR, json={"value": 22.5}, headers=key_headers(secret)).status_code == 200
    assert admin.delete(f"/v1/keys/{created['id']}").status_code == 204
    assert c.get("/v1/accessories", headers=key_headers(secret)).status_code == 401
    assert admin.get("/v1/keys").json()[0]["status"] == "revoked"


def test_key_scopes_are_enforced(admin, app):
    ro = TestClient(app)
    secret = new_key(admin, scopes=["accessories:read"])["key"]
    assert ro.get("/v1/accessories", headers=key_headers(secret)).status_code == 200
    assert ro.put(CHAR, json={"value": 22.5}, headers=key_headers(secret)).status_code == 403
    assert ro.get("/v1/pairings", headers=key_headers(secret)).status_code == 403  # no pairings:read
    assert ro.get("/v1/discovery", headers=key_headers(secret)).status_code == 403


def test_a_key_can_never_administer(admin, app):
    r = admin.post("/v1/keys", json={"name": "k", "scopes": ["admin"]})
    assert r.status_code == 400
    secret = new_key(admin, scopes=["accessories:read", "accessories:write", "pairings:read", "pairings:manage"])["key"]
    c = TestClient(app)
    for path in ("/v1/keys", "/v1/users"):
        assert c.get(path, headers=key_headers(secret)).status_code == 403


def test_key_restricted_to_a_pairing(admin, app):
    mine = new_key(admin, scopes=["accessories:read", "accessories:write", "pairings:read"], pairings=["ecobee"])["key"]
    other = new_key(admin, scopes=["accessories:read", "accessories:write", "pairings:read"], pairings=["somewhere-else"])["key"]
    c = TestClient(app)
    assert c.put(CHAR, json={"value": 22.5}, headers=key_headers(mine)).status_code == 200
    assert [p["alias"] for p in c.get("/v1/pairings", headers=key_headers(mine)).json()] == ["ecobee"]
    # a key for another pairing sees nothing of ecobee, and cannot tell it exists
    h = key_headers(other)
    assert c.get("/v1/pairings", headers=h).json() == []
    assert c.get("/v1/accessories", headers=h).json() == []
    assert c.get("/v1/accessories?pairing=ecobee", headers=h).status_code == 404
    assert c.get("/v1/pairings/ecobee", headers=h).status_code == 404
    assert c.get(CHAR, headers=h).status_code == 404
    assert c.put(CHAR, json={"value": 22.5}, headers=h).status_code == 404
    assert c.get("/v1/events?pairing=ecobee", headers=h).status_code == 404
    assert all(d["pairing"] is None for d in c.get("/v1/discovery", headers=h).json())


def test_restricted_keys_cannot_get_manage_scope(admin):
    r = admin.post("/v1/keys", json={"name": "k", "scopes": ["pairings:manage"], "pairings": ["ecobee"]})
    assert r.status_code == 400


def test_unrestricted_manage_key_can_reach_pairing_creation(admin, app):
    secret = new_key(admin, scopes=["pairings:manage"])["key"]
    r = TestClient(app).post("/v1/pairings", json={"device_id": "x", "setup_code": "123", "alias": "x"}, headers=key_headers(secret))
    assert r.status_code == 400  # passed auth, rejected the bad code by validation


def test_key_expiry_is_recorded(admin):
    k = new_key(admin, expires_in_days=30)
    assert k["expires_at"] is not None and k["status"] == "active"
    assert admin.post("/v1/keys", json={"name": "k", "scopes": ["accessories:read"], "expires_in_days": 0}).status_code == 422


def test_unknown_key_id_cannot_be_revoked(admin):
    assert admin.delete("/v1/keys/00000000").status_code == 404


# ------------------------------------------------------------------------------ user management


def test_admin_manages_users(admin, make_client):
    alice = add_user(admin, "alice", "viewer")
    assert admin.post("/v1/users", json={"username": "alice", "password": PW, "role": "viewer"}).status_code == 409
    assert admin.patch(f"/v1/users/{alice['id']}", json={"role": "operator"}).json()["role"] == "operator"
    assert admin.patch(f"/v1/users/{alice['id']}", json={"role": "root"}).status_code == 400
    s = login(make_client, "alice")
    admin.patch(f"/v1/users/{alice['id']}", json={"password": "another long password"})
    assert s.get("/v1/auth/me").status_code == 401  # reset kicks them out
    assert make_client().post("/v1/auth/login", json={"username": "alice", "password": "another long password"}).status_code == 200
    admin.patch(f"/v1/users/{alice['id']}", json={"disabled": True})
    assert make_client().post("/v1/auth/login", json={"username": "alice", "password": "another long password"}).status_code == 401
    assert admin.delete(f"/v1/users/{alice['id']}").status_code == 204


def test_admin_cannot_lock_themselves_or_the_last_admin_out(admin):
    me = admin.get("/v1/auth/me").json()["user_id"]
    assert admin.delete(f"/v1/users/{me}").status_code == 400
    assert admin.patch(f"/v1/users/{me}", json={"disabled": True}).status_code == 400
    assert admin.patch(f"/v1/users/{me}", json={"role": "viewer"}).status_code == 409  # last enabled admin


def test_user_changes_their_own_password(admin, make_client):
    add_user(admin, "alice", "viewer")
    a, other = login(make_client, "alice"), login(make_client, "alice")
    assert a.post("/v1/auth/password", json={"current_password": "wrong wrong wrong", "new_password": "a new long password"}).status_code == 401
    assert a.post("/v1/auth/password", json={"current_password": PW, "new_password": "short"}).status_code == 400
    assert a.post("/v1/auth/password", json={"current_password": PW, "new_password": "a new long password"}).status_code == 204
    assert a.get("/v1/auth/me").status_code == 200  # this session survives
    assert other.get("/v1/auth/me").status_code == 401  # the other one does not
    assert make_client().post("/v1/auth/login", json={"username": "alice", "password": "a new long password"}).status_code == 200


def test_bootstrap_has_no_password_to_change(app):
    r = TestClient(app).post("/v1/auth/password", json={"current_password": "x", "new_password": "y" * 12}, headers=BOOT_H)
    assert r.status_code == 403


def test_scopes_catalogue_needs_auth(app, admin):
    assert TestClient(app).get("/v1/auth/scopes").status_code == 401
    body = admin.get("/v1/auth/scopes").json()
    assert {s["name"] for s in body["scopes"]} == {"accessories:read", "accessories:write", "pairings:read", "pairings:manage"}
    assert "admin" in body["roles"]["admin"] and "admin" not in body["roles"]["operator"]
