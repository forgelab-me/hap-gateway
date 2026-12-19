import time

import pytest

from hap_gateway import auth
from hap_gateway.auth import AuthStore, RateLimiter, hash_password, verify_password
from hap_gateway.errors import BadRequest, Conflict, InvalidCredentials, NotFound, RateLimited

PW = "correct horse battery"


@pytest.fixture(autouse=True)
def cheap_scrypt(monkeypatch):
    monkeypatch.setattr(auth, "SCRYPT_N", 2**4)  # keep the suite fast; production uses 2**15


@pytest.fixture
def store():
    s = AuthStore(":memory:")
    yield s
    s.close()


# ------------------------------------------------------------------------------- passwords


def test_password_roundtrip_and_salting():
    a, b = hash_password(PW), hash_password(PW)
    assert a != b and a.startswith("scrypt$")
    assert verify_password(PW, a) and verify_password(PW, b)
    assert not verify_password(PW + "x", a)


@pytest.mark.parametrize("stored", ["", "garbage", "scrypt$1$2$3", "bcrypt$a$b$c$d$e", "scrypt$x$8$1$!!$!!"])
def test_verify_password_never_raises_on_bad_hashes(stored):
    assert verify_password(PW, stored) is False


# ---------------------------------------------------------------------------------- users


def test_create_and_login_user_case_insensitively(store):
    user = store.create_user("Alice", PW, "operator")
    assert user["username"] == "alice" and "password_hash" not in user
    assert store.verify_login("ALICE", PW)["id"] == user["id"]
    assert store.get_user(user["id"])["last_login_at"] is not None


@pytest.mark.parametrize("name", ["", "a", "has space", "UP per!", "-lead", "x" * 33])
def test_bad_usernames(store, name):
    with pytest.raises(BadRequest):
        store.create_user(name, PW, "viewer")


def test_password_policy_and_role_and_duplicates(store):
    with pytest.raises(BadRequest):
        store.create_user("bob", "short", "viewer")
    with pytest.raises(BadRequest):
        store.create_user("bob", PW, "root")
    store.create_user("bob", PW, "viewer")
    with pytest.raises(Conflict):
        store.create_user("BOB", PW, "viewer")


def test_login_failures_are_indistinguishable(store):
    store.create_user("alice", PW, "viewer")
    for name, pw in (("alice", "wrong password!!"), ("nobody", PW)):
        with pytest.raises(InvalidCredentials) as e:
            store.verify_login(name, pw)
        assert str(e.value) == "invalid username or password"


def test_disabled_user_cannot_login_or_use_sessions(store):
    admin = store.create_user("root", PW, "admin")
    user = store.create_user("alice", PW, "operator")
    token = store.create_session(user["id"])
    assert store.resolve_session(token) is not None
    store.update_user(user["id"], disabled=True)
    with pytest.raises(InvalidCredentials):
        store.verify_login("alice", PW)
    assert store.resolve_session(token) is None
    assert admin["id"] != user["id"]


def test_last_enabled_admin_is_protected(store):
    only = store.create_user("root", PW, "admin")
    for change in ({"role": "viewer"}, {"disabled": True}):
        with pytest.raises(Conflict):
            store.update_user(only["id"], **change)
    with pytest.raises(Conflict):
        store.delete_user(only["id"])
    second = store.create_user("second", PW, "admin")
    store.update_user(only["id"], role="viewer")  # fine now: another admin remains
    with pytest.raises(Conflict):
        store.delete_user(second["id"])


def test_password_change_revokes_other_sessions_only(store):
    u = store.create_user("alice", PW, "operator")
    keep, other = store.create_session(u["id"]), store.create_session(u["id"])
    store.update_user(u["id"], password="a brand new password", keep_session=keep)
    assert store.resolve_session(keep) is not None and store.resolve_session(other) is None
    assert store.verify_login("alice", "a brand new password")
    with pytest.raises(InvalidCredentials):
        store.verify_login("alice", PW)


def test_deleting_a_user_deletes_their_sessions(store):
    store.create_user("root", PW, "admin")
    u = store.create_user("alice", PW, "viewer")
    token = store.create_session(u["id"])
    store.delete_user(u["id"])
    assert store.resolve_session(token) is None
    with pytest.raises(NotFound):
        store.get_user(u["id"])


# -------------------------------------------------------------------------------- sessions


def test_session_roles_map_to_scopes(store):
    for role, can_write, is_admin in (("admin", True, True), ("operator", True, False), ("viewer", False, False)):
        u = store.create_user(f"u-{role}", PW, role)
        p = store.resolve_session(store.create_session(u["id"]))
        assert p.kind == "user" and p.role == role
        assert p.can("accessories:write") is can_write and p.can("admin") is is_admin
        assert p.can("accessories:read") and p.allows("anything")


def test_session_expiry_idle_sliding_and_absolute(store, monkeypatch):
    u = store.create_user("alice", PW, "viewer")
    t0 = 1_000_000
    monkeypatch.setattr(auth, "now", lambda: t0)
    token = store.create_session(u["id"])
    monkeypatch.setattr(auth, "now", lambda: t0 + 4 * 86400)
    assert store.resolve_session(token) is not None  # used at day 4: window slides to day 11
    monkeypatch.setattr(auth, "now", lambda: t0 + 10 * 86400)
    assert store.resolve_session(token) is not None
    monkeypatch.setattr(auth, "now", lambda: t0 + 18 * 86400)  # idle > 7 days since day 10
    assert store.resolve_session(token) is None
    # absolute cap: keep it alive daily, it still dies at 30 days
    monkeypatch.setattr(auth, "now", lambda: t0)
    token = store.create_session(u["id"])
    for day in range(1, 30):
        monkeypatch.setattr(auth, "now", lambda d=day: t0 + d * 86400)
        assert store.resolve_session(token) is not None
    monkeypatch.setattr(auth, "now", lambda: t0 + 31 * 86400)
    assert store.resolve_session(token) is None


def test_unknown_and_deleted_sessions(store):
    u = store.create_user("alice", PW, "viewer")
    token = store.create_session(u["id"])
    assert store.resolve_session("nope") is None
    store.delete_session(token)
    assert store.resolve_session(token) is None


def test_session_token_is_not_stored_in_clear(store):
    u = store.create_user("alice", PW, "viewer")
    token = store.create_session(u["id"])
    assert store._one("SELECT 1 FROM sessions WHERE token_hash=?", token) is None


# ------------------------------------------------------------------------------------ keys


def test_key_secret_is_shown_once_and_resolves(store):
    view, secret = store.create_key("orbitmesh", ["accessories:read", "accessories:write"], ["ecobee"], None, "root")
    assert secret.startswith("hapgw_") and view["id"] in secret and secret not in str(view)
    p = store.resolve_key(secret)
    assert p.kind == "key" and p.name == "orbitmesh" and p.key_id == view["id"]
    assert p.can("accessories:write") and not p.can("pairings:manage") and not p.can("admin")
    assert p.allows("ecobee") and not p.allows("other")
    assert store._one("SELECT 1 FROM api_keys WHERE secret_hash=?", secret) is None  # only the hash is stored
    assert secret not in str(store.list_keys())


def test_unrestricted_key_allows_every_pairing(store):
    _, secret = store.create_key("k", ["pairings:read"], None, None, "root")
    p = store.resolve_key(secret)
    assert p.pairings is None and p.allows("whatever")


@pytest.mark.parametrize(
    "kwargs",
    [
        {"name": "", "scopes": ["accessories:read"]},
        {"name": "k", "scopes": []},
        {"name": "k", "scopes": ["admin"]},  # admin can never be granted to a key
        {"name": "k", "scopes": ["bogus"]},
        {"name": "k", "scopes": ["pairings:manage"], "pairings": ["ecobee"]},  # manage needs an unrestricted key
        {"name": "k", "scopes": ["accessories:read"], "pairings": []},
        {"name": "k", "scopes": ["accessories:read"], "pairings": ["Bad Alias"]},
        {"name": "k", "scopes": ["accessories:read"], "expires_at": 1},
    ],
)
def test_key_validation(store, kwargs):
    kwargs.setdefault("pairings", None)
    kwargs.setdefault("expires_at", None)
    with pytest.raises(BadRequest):
        store.create_key(created_by="root", **kwargs)


def test_wrong_malformed_revoked_and_expired_keys_do_not_resolve(store, monkeypatch):
    view, secret = store.create_key("k", ["accessories:read"], None, auth.now() + 3600, "root")
    assert store.resolve_key(secret)
    for bad in ("", "hapgw_", "hapgw_" + view["id"], secret[:-1] + ("0" if secret[-1] != "0" else "1"), "other_" + secret[6:]):
        assert store.resolve_key(bad) is None
    monkeypatch.setattr(auth, "now", lambda: time.time() + 7200)
    assert store.resolve_key(secret) is None  # expired
    assert store.list_keys()[0]["status"] == "expired"
    monkeypatch.undo()
    store.revoke_key(view["id"])
    assert store.resolve_key(secret) is None and store.list_keys()[0]["status"] == "revoked"
    with pytest.raises(NotFound):
        store.revoke_key(view["id"])


def test_last_used_is_recorded(store):
    view, secret = store.create_key("k", ["accessories:read"], None, None, "root")
    assert store.list_keys()[0]["last_used_at"] is None
    store.resolve_key(secret)
    assert store.list_keys()[0]["last_used_at"] is not None and view["last_used_at"] is None


# ----------------------------------------------------------------------------- rate limiter


def test_rate_limiter_blocks_after_limit_and_resets():
    rl = RateLimiter(3, 60)
    for _ in range(3):
        rl.check("ip:1")
        rl.hit("ip:1")
    with pytest.raises(RateLimited):
        rl.check("ip:1")
    rl.check("ip:2")  # other keys unaffected
    rl.reset("ip:1")
    rl.check("ip:1")


def test_rate_limiter_window_expires(monkeypatch):
    rl = RateLimiter(1, 10)
    rl.hit("k")
    with pytest.raises(RateLimited):
        rl.check("k")
    base = time.monotonic()
    monkeypatch.setattr(time, "monotonic", lambda: base + 11)
    rl.check("k")
