"""Accounts, UI sessions and API keys, stored in a SQLite file in the data directory.

Credentials, from most to least powerful:

* the **bootstrap token** (``HAPGW_TOKEN`` / ``<data>/api-token``): full access, proves ownership of the
  host when creating the first account, and is the break-glass credential;
* a **user account** (username + password) with a role - ``admin``, ``operator`` or ``viewer``: signs in to
  the UI and gets an HttpOnly session cookie;
* an **API key** (``hapgw_<id>_<secret>``): for programs. It carries explicit scopes, optionally only for
  some pairings, optionally an expiry. Keys can never hold the ``admin`` scope.

Secrets are never stored: passwords are scrypt-hashed with a per-user salt; session tokens and API key
secrets are high-entropy random values stored as SHA-256 hashes (so a copy of the database does not hand
out working credentials).
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
import secrets
import sqlite3
import threading
import time
from collections import defaultdict, deque
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .errors import BadRequest, Conflict, InvalidCredentials, NotFound, RateLimited

SCOPE_DESCRIPTIONS = {
    "accessories:read": "Read accessories, characteristic values and the live event stream",
    "accessories:write": "Change characteristic values (setpoints, switches...)",
    "pairings:read": "List pairings and what is announced on the network",
    "pairings:manage": "Pair and unpair accessories (only for keys that are not restricted to some pairings)",
}
SCOPES = tuple(SCOPE_DESCRIPTIONS)
ROLE_SCOPES: dict[str, frozenset[str]] = {
    "admin": frozenset(SCOPES) | {"admin"},
    "operator": frozenset({"accessories:read", "accessories:write", "pairings:read"}),
    "viewer": frozenset({"accessories:read", "pairings:read"}),
}
KEY_PREFIX = "hapgw_"

SESSION_IDLE_SECONDS = 7 * 86400  # sliding: a session unused for a week expires
SESSION_MAX_SECONDS = 30 * 86400  # absolute: sign in again at least monthly
MIN_PASSWORD_LENGTH = 10
SCRYPT_N, SCRYPT_R, SCRYPT_P = 2**15, 8, 1  # ~100 ms and 32 MiB per hash; tests lower SCRYPT_N

USERNAME_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{1,31}$")
ALIAS_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,31}$")


def now() -> int:
    return int(time.time())


# ------------------------------------------------------------------------------------ principals


@dataclass(frozen=True)
class Principal:
    """Who is calling and what they may do."""

    kind: str  # "bootstrap" | "user" | "key"
    name: str
    scopes: frozenset[str]
    pairings: frozenset[str] | None = None  # None = every pairing
    role: str | None = None
    user_id: int | None = None
    key_id: str | None = None

    def can(self, scope: str) -> bool:
        return scope in self.scopes

    def allows(self, alias: str) -> bool:
        return self.pairings is None or alias in self.pairings

    def view(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "name": self.name,
            "role": self.role,
            "scopes": sorted(self.scopes),
            "pairings": None if self.pairings is None else sorted(self.pairings),
            "user_id": self.user_id,
        }


BOOTSTRAP = Principal("bootstrap", "bootstrap token", ROLE_SCOPES["admin"], role="admin")


# --------------------------------------------------------------------------------- passwords


def _b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode()


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    digest = hashlib.scrypt(password.encode(), salt=salt, n=SCRYPT_N, r=SCRYPT_R, p=SCRYPT_P, maxmem=256 * 1024 * 1024, dklen=32)
    return f"scrypt${SCRYPT_N}${SCRYPT_R}${SCRYPT_P}${_b64(salt)}${_b64(digest)}"


def verify_password(password: str, stored: str) -> bool:
    try:
        scheme, n, r, p, salt, digest = stored.split("$")
        if scheme != "scrypt":
            return False
        expected = base64.b64decode(digest)
        actual = hashlib.scrypt(
            password.encode(), salt=base64.b64decode(salt), n=int(n), r=int(r), p=int(p),
            maxmem=256 * 1024 * 1024, dklen=len(expected),
        )
    except (ValueError, TypeError):
        return False
    return hmac.compare_digest(actual, expected)


def _sha256(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


# ------------------------------------------------------------------------------- rate limiting


class RateLimiter:
    """In-memory sliding window of *failures*; ``check`` refuses once the limit is reached."""

    def __init__(self, limit: int, window_seconds: float) -> None:
        self.limit, self.window = limit, window_seconds
        self._hits: dict[str, deque[float]] = defaultdict(deque)

    def _prune(self, key: str) -> deque[float]:
        hits = self._hits[key]
        cutoff = time.monotonic() - self.window
        while hits and hits[0] < cutoff:
            hits.popleft()
        return hits

    def check(self, *keys: str) -> None:
        for key in keys:
            if len(self._prune(key)) >= self.limit:
                raise RateLimited("too many failed attempts; wait a few minutes before trying again")

    def hit(self, *keys: str) -> None:
        for key in keys:
            self._prune(key).append(time.monotonic())

    def reset(self, *keys: str) -> None:
        for key in keys:
            self._hits.pop(key, None)


# ---------------------------------------------------------------------------------------- store

_SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  username TEXT NOT NULL UNIQUE,
  password_hash TEXT NOT NULL,
  role TEXT NOT NULL,
  disabled INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL,
  last_login_at INTEGER
);
CREATE TABLE IF NOT EXISTS sessions (
  token_hash TEXT PRIMARY KEY,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  created_at INTEGER NOT NULL,
  last_seen INTEGER NOT NULL,
  expires_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS api_keys (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  secret_hash TEXT NOT NULL,
  scopes TEXT NOT NULL,
  pairings TEXT,
  created_at INTEGER NOT NULL,
  created_by TEXT NOT NULL,
  last_used_at INTEGER,
  expires_at INTEGER,
  revoked_at INTEGER
);
"""

# A real hash to verify against when the user does not exist, so timing does not reveal valid usernames.
_DUMMY_HASH = hash_password("dummy-password-for-timing")


def validate_username(username: str) -> str:
    username = username.strip().lower()
    if not USERNAME_RE.match(username):
        raise BadRequest("username must be 2-32 characters: lowercase letters, digits, '.', '_' or '-'")
    return username


def validate_password(password: str) -> None:
    if len(password) < MIN_PASSWORD_LENGTH:
        raise BadRequest(f"the password must have at least {MIN_PASSWORD_LENGTH} characters")
    if len(password) > 256:
        raise BadRequest("the password is too long (256 characters max)")


class AuthStore:
    def __init__(self, path: str | Path = ":memory:") -> None:
        self._lock = threading.RLock()
        if str(path) != ":memory:":
            Path(path).parent.mkdir(parents=True, exist_ok=True)
        self._db = sqlite3.connect(str(path), check_same_thread=False, isolation_level=None)
        self._db.row_factory = sqlite3.Row
        self._db.execute("PRAGMA foreign_keys=ON")
        with self._lock:
            self._db.executescript(_SCHEMA)
        if str(path) != ":memory:":
            try:
                Path(path).chmod(0o600)
            except OSError:  # not supported on every filesystem
                pass

    def close(self) -> None:
        with self._lock:
            self._db.close()

    def _one(self, sql: str, *args: Any) -> sqlite3.Row | None:
        with self._lock:
            return self._db.execute(sql, args).fetchone()

    def _all(self, sql: str, *args: Any) -> list[sqlite3.Row]:
        with self._lock:
            return self._db.execute(sql, args).fetchall()

    def _run(self, sql: str, *args: Any) -> int:
        with self._lock:
            return self._db.execute(sql, args).rowcount

    # -- users

    @staticmethod
    def _user_view(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": row["id"], "username": row["username"], "role": row["role"], "disabled": bool(row["disabled"]),
            "created_at": row["created_at"], "last_login_at": row["last_login_at"],
        }

    def has_users(self) -> bool:
        return self._one("SELECT 1 FROM users LIMIT 1") is not None

    def _enabled_admins(self) -> int:
        return self._one("SELECT COUNT(*) AS n FROM users WHERE role='admin' AND disabled=0")["n"]

    def create_user(self, username: str, password: str, role: str) -> dict[str, Any]:
        username = validate_username(username)
        validate_password(password)
        if role not in ROLE_SCOPES:
            raise BadRequest(f"role must be one of {sorted(ROLE_SCOPES)}")
        with self._lock:
            if self._one("SELECT 1 FROM users WHERE username=?", username):
                raise Conflict(f"the username {username!r} is already taken")
            self._run("INSERT INTO users (username, password_hash, role, created_at) VALUES (?,?,?,?)",
                      username, hash_password(password), role, now())
            return self._user_view(self._one("SELECT * FROM users WHERE username=?", username))

    def list_users(self) -> list[dict[str, Any]]:
        return [self._user_view(r) for r in self._all("SELECT * FROM users ORDER BY username")]

    def get_user(self, user_id: int) -> dict[str, Any]:
        row = self._one("SELECT * FROM users WHERE id=?", user_id)
        if row is None:
            raise NotFound(f"no user with id {user_id}")
        return self._user_view(row)

    def get_user_by_name(self, username: str) -> dict[str, Any]:
        row = self._one("SELECT * FROM users WHERE username=?", username.strip().lower())
        if row is None:
            raise NotFound(f"no user named {username!r}")
        return self._user_view(row)

    def verify_login(self, username: str, password: str) -> dict[str, Any]:
        """Return the user, or raise InvalidCredentials (same error and similar timing for every failure)."""
        row = self._one("SELECT * FROM users WHERE username=?", username.strip().lower())
        ok = verify_password(password, row["password_hash"] if row else _DUMMY_HASH)
        if not (row and ok) or row["disabled"]:
            raise InvalidCredentials("invalid username or password")
        self.record_login(row["id"])
        return self._user_view(row)

    def record_login(self, user_id: int) -> None:
        self._run("UPDATE users SET last_login_at=? WHERE id=?", now(), user_id)

    def check_password(self, user_id: int, password: str) -> bool:
        row = self._one("SELECT password_hash FROM users WHERE id=?", user_id)
        return bool(row) and verify_password(password, row["password_hash"])

    def update_user(self, user_id: int, *, role: str | None = None, password: str | None = None,
                    disabled: bool | None = None, keep_session: str | None = None) -> dict[str, Any]:
        with self._lock:
            current = self.get_user(user_id)
            if role is not None and role not in ROLE_SCOPES:
                raise BadRequest(f"role must be one of {sorted(ROLE_SCOPES)}")
            loses_admin = current["role"] == "admin" and not current["disabled"] and (
                (role is not None and role != "admin") or disabled is True)
            if loses_admin and self._enabled_admins() <= 1:
                raise Conflict("this is the last enabled administrator")
            if password is not None:
                validate_password(password)
                self._run("UPDATE users SET password_hash=? WHERE id=?", hash_password(password), user_id)
            if role is not None:
                self._run("UPDATE users SET role=? WHERE id=?", role, user_id)
            if disabled is not None:
                self._run("UPDATE users SET disabled=? WHERE id=?", int(disabled), user_id)
            if password is not None or disabled:
                self.delete_user_sessions(user_id, keep=keep_session)
            return self.get_user(user_id)

    def delete_user(self, user_id: int) -> None:
        with self._lock:
            current = self.get_user(user_id)
            if current["role"] == "admin" and not current["disabled"] and self._enabled_admins() <= 1:
                raise Conflict("this is the last enabled administrator")
            self._run("DELETE FROM users WHERE id=?", user_id)  # sessions go with it (ON DELETE CASCADE)

    # -- sessions

    def create_session(self, user_id: int) -> str:
        token = secrets.token_urlsafe(32)
        t = now()
        with self._lock:
            self._run("DELETE FROM sessions WHERE expires_at < ?", t)
            self._run("INSERT INTO sessions (token_hash, user_id, created_at, last_seen, expires_at) VALUES (?,?,?,?,?)",
                      _sha256(token), user_id, t, t, t + SESSION_IDLE_SECONDS)
        return token

    def resolve_session(self, token: str) -> Principal | None:
        t = now()
        row = self._one(
            "SELECT s.*, u.username, u.role, u.disabled FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.token_hash=?",
            _sha256(token))
        if row is None or row["disabled"] or t >= row["expires_at"] or t >= row["created_at"] + SESSION_MAX_SECONDS:
            return None
        if t - row["last_seen"] > 3600:  # slide the idle window, at most hourly
            self._run("UPDATE sessions SET last_seen=?, expires_at=? WHERE token_hash=?",
                      t, min(t + SESSION_IDLE_SECONDS, row["created_at"] + SESSION_MAX_SECONDS), _sha256(token))
        return Principal("user", row["username"], ROLE_SCOPES[row["role"]], role=row["role"], user_id=row["user_id"])

    def delete_session(self, token: str) -> None:
        self._run("DELETE FROM sessions WHERE token_hash=?", _sha256(token))

    def delete_user_sessions(self, user_id: int, keep: str | None = None) -> None:
        if keep:
            self._run("DELETE FROM sessions WHERE user_id=? AND token_hash<>?", user_id, _sha256(keep))
        else:
            self._run("DELETE FROM sessions WHERE user_id=?", user_id)

    # -- API keys

    @staticmethod
    def _key_view(row: sqlite3.Row) -> dict[str, Any]:
        t = now()
        status = "revoked" if row["revoked_at"] else "expired" if row["expires_at"] and row["expires_at"] <= t else "active"
        return {
            "id": row["id"], "name": row["name"], "prefix": f"{KEY_PREFIX}{row['id']}_…",
            "scopes": json.loads(row["scopes"]), "pairings": json.loads(row["pairings"]) if row["pairings"] else None,
            "created_at": row["created_at"], "created_by": row["created_by"], "last_used_at": row["last_used_at"],
            "expires_at": row["expires_at"], "revoked_at": row["revoked_at"], "status": status,
        }

    def create_key(self, name: str, scopes: list[str], pairings: list[str] | None, expires_at: int | None,
                   created_by: str) -> tuple[dict[str, Any], str]:
        name = name.strip()
        if not 1 <= len(name) <= 64:
            raise BadRequest("the key needs a name (1-64 characters)")
        unknown = sorted(set(scopes) - set(SCOPES))
        if unknown:
            raise BadRequest(f"unknown or not grantable scope(s): {', '.join(unknown)}")
        if not scopes:
            raise BadRequest("give the key at least one scope")
        if pairings is not None:
            if not pairings:
                raise BadRequest("pairings must list at least one alias, or be omitted for all pairings")
            if any(not ALIAS_RE.match(a) for a in pairings):
                raise BadRequest("invalid pairing alias")
            if "pairings:manage" in scopes:
                raise BadRequest("'pairings:manage' needs a key that is not restricted to some pairings")
        if expires_at is not None and expires_at <= now():
            raise BadRequest("the expiry is in the past")
        key_id = secrets.token_hex(4)
        secret = f"{KEY_PREFIX}{key_id}_{secrets.token_hex(24)}"
        self._run(
            "INSERT INTO api_keys (id, name, secret_hash, scopes, pairings, created_at, created_by, expires_at) VALUES (?,?,?,?,?,?,?,?)",
            key_id, name, _sha256(secret), json.dumps(sorted(set(scopes))),
            json.dumps(sorted(set(pairings))) if pairings else None, now(), created_by, expires_at)
        return self._key_view(self._one("SELECT * FROM api_keys WHERE id=?", key_id)), secret

    def list_keys(self) -> list[dict[str, Any]]:
        return [self._key_view(r) for r in self._all("SELECT * FROM api_keys ORDER BY created_at DESC")]

    def revoke_key(self, key_id: str) -> None:
        if self._run("UPDATE api_keys SET revoked_at=? WHERE id=? AND revoked_at IS NULL", now(), key_id) == 0:
            raise NotFound(f"no active key with id {key_id!r}")

    def resolve_key(self, secret: str) -> Principal | None:
        if not secret.startswith(KEY_PREFIX) or secret[len(KEY_PREFIX) + 8 : len(KEY_PREFIX) + 9] != "_":
            return None
        key_id = secret[len(KEY_PREFIX) : len(KEY_PREFIX) + 8]
        row = self._one("SELECT * FROM api_keys WHERE id=?", key_id)
        digest = _sha256(secret)
        if row is None or not hmac.compare_digest(digest, row["secret_hash"]):
            return None
        t = now()
        if row["revoked_at"] or (row["expires_at"] and row["expires_at"] <= t):
            return None
        if not row["last_used_at"] or t - row["last_used_at"] >= 60:  # throttle writes
            self._run("UPDATE api_keys SET last_used_at=? WHERE id=?", t, key_id)
        pairings = json.loads(row["pairings"]) if row["pairings"] else None
        return Principal("key", row["name"], frozenset(json.loads(row["scopes"])),
                         None if pairings is None else frozenset(pairings), key_id=key_id)
