"""Entry point: ``hap-gateway`` / ``python -m hap_gateway``.

    hap-gateway [serve]                 run the gateway
    hap-gateway users list              recovery / provisioning without the UI (reads <data>/auth.db directly)
    hap-gateway users add NAME [--role admin|operator|viewer] [--password-stdin]
    hap-gateway users passwd NAME [--password-stdin]
    hap-gateway healthcheck             exit 0 if the running gateway answers (what the container's HEALTHCHECK calls)

Configuration (environment variables):

    HAPGW_DATA   directory for pairings.json, auth.db and the generated token  (default ./data)
    HAPGW_TOKEN  bootstrap token; if unset, one is generated into <data>/api-token on first start
    HAPGW_HOST   listen address                                                (default 0.0.0.0)
    HAPGW_PORT   listen port                                                   (default 8480)
    HAPGW_LOG    log level                                                     (default INFO)
    HAPGW_TLS_CERT  PEM certificate (chain included) to serve HTTPS; unset = plain HTTP
    HAPGW_TLS_KEY   PEM private key of that certificate (omit if it is in the certificate file)

    HAPGW_IN_CONTAINER=1 (set by the image) makes the gateway warn if the data directory is not a mounted volume.
"""
from __future__ import annotations

import argparse
import getpass
import logging
import os
import secrets
import ssl
import sys
import tempfile
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

import uvicorn

from .api import create_app
from .auth import ROLE_SCOPES, AuthStore
from .errors import GatewayError
from .gateway import Gateway

log = logging.getLogger("hap_gateway")


def data_dir() -> Path:
    return Path(os.environ.get("HAPGW_DATA", "data"))


def prepare_data_dir(directory: Path) -> Path:
    """Create the data directory if needed and check it can really be written, with an actionable message.

    Without this, a directory owned by someone else (typically a bind mount created by root, while the image
    runs as uid 10001) surfaces as ``sqlite3.OperationalError: unable to open database file``.
    """
    who = f"uid {os.getuid()}" if hasattr(os, "getuid") else "the user running the gateway"
    try:
        directory.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryFile(dir=directory):  # a real write: os.access() lies on some filesystems
            pass
    except OSError as exc:
        raise SystemExit(
            f"error: the data directory {directory} is not writable by {who} ({exc.strerror or exc}).\n"
            f"       Give that user ownership of it (in a container with a bind mount: `chown 10001 <host folder>`),\n"
            f"       or use a named volume, or point HAPGW_DATA elsewhere."
        ) from exc
    for name in ("auth.db", "pairings.json"):  # restored from a backup by another user?
        path = directory / name
        if path.exists() and not os.access(path, os.R_OK | os.W_OK):
            raise SystemExit(f"error: {path} exists but {who} cannot read and write it; fix its owner or permissions.")
    if os.environ.get("HAPGW_IN_CONTAINER") == "1" and not os.path.ismount(directory):
        log.warning(
            "%s is not a mounted volume: the pairing keys and accounts live in the container itself and are lost "
            "when it is removed. Start it with -v <volume>:%s (see the README).", directory, directory,
        )
    return directory


def load_token(directory: Path) -> str:
    """Bootstrap token from HAPGW_TOKEN, else from <data>/api-token (created on first start)."""
    env = os.environ.get("HAPGW_TOKEN", "").strip()
    if env:
        return env
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / "api-token"
    if path.exists():
        return path.read_text(encoding="utf-8").strip()
    token = secrets.token_urlsafe(32)
    path.write_text(token + "\n", encoding="utf-8")
    try:
        path.chmod(0o600)
    except OSError:  # not supported on every filesystem (Windows, some bind mounts)
        pass
    log.warning("generated a bootstrap token and stored it in %s (it is not logged)", path)
    return token


def tls_settings() -> dict[str, str]:
    """uvicorn's TLS arguments from HAPGW_TLS_CERT / HAPGW_TLS_KEY; empty when TLS is not configured.

    The pair is loaded here once, so a wrong path, an unreadable file or a key that does not belong to the
    certificate stops the start with a sentence rather than a traceback from inside uvicorn.
    """
    cert = os.environ.get("HAPGW_TLS_CERT", "").strip()
    key = os.environ.get("HAPGW_TLS_KEY", "").strip()
    if not cert:
        if key:
            raise SystemExit("error: HAPGW_TLS_KEY is set but HAPGW_TLS_CERT is not: set both, or neither.")
        return {}
    for name, path in (("HAPGW_TLS_CERT", cert), ("HAPGW_TLS_KEY", key)):
        if path and not os.access(path, os.R_OK):
            raise SystemExit(f"error: {name} points to {path}, which does not exist or cannot be read by this user.")
    try:
        ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER).load_cert_chain(cert, key or None)
    except (ssl.SSLError, OSError) as exc:
        detail = getattr(exc, "reason", None) or getattr(exc, "strerror", None) or exc
        raise SystemExit(
            f"error: cannot load the TLS certificate {cert}" + (f" with the key {key}" if key else "")
            + f" ({detail}). Both must be PEM, the key must match the certificate and must not be password protected."
        ) from exc
    # No key file: the certificate file holds the private key as well (uvicorn then reads both from it).
    return {"ssl_certfile": cert, **({"ssl_keyfile": key} if key else {})}


def serve() -> None:
    tls = tls_settings()  # first: nothing is created in the data directory when the configuration is wrong
    directory = prepare_data_dir(data_dir())
    auth = AuthStore(directory / "auth.db")
    token = load_token(directory)
    if not auth.has_users():
        log.warning(
            "no account yet: open the UI (/ui/) and create the first administrator with the bootstrap token "
            "(%s), or run `hap-gateway users add NAME --role admin`",
            "HAPGW_TOKEN" if os.environ.get("HAPGW_TOKEN") else directory / "api-token",
        )
    app = create_app(Gateway(directory), token, manage_lifecycle=True, auth=auth)
    if tls:
        log.info("serving HTTPS with the certificate %s (read at start: restart to pick up a renewed one)", tls["ssl_certfile"])
    uvicorn.run(app, host=os.environ.get("HAPGW_HOST", "0.0.0.0"), port=int(os.environ.get("HAPGW_PORT", "8480")), log_level="info", **tls)


def health_url() -> str:
    """Where the gateway listens, as a client can reach it: follows HAPGW_HOST / HAPGW_PORT."""
    host = os.environ.get("HAPGW_HOST", "").strip() or "0.0.0.0"
    if host == "0.0.0.0":
        host = "127.0.0.1"
    elif host in ("::", "[::]"):
        host = "::1"
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"  # IPv6 literal
    scheme = "https" if os.environ.get("HAPGW_TLS_CERT", "").strip() else "http"
    return f"{scheme}://{host}:{os.environ.get('HAPGW_PORT', '8480')}/healthz"


def healthcheck() -> None:
    url = health_url()
    context = None
    if url.startswith("https:"):
        # The check dials an address (127.0.0.1) the certificate is not issued for, and only asks this very
        # process whether it is up: the certificate is not what is being checked.
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    try:
        with urllib.request.urlopen(url, timeout=3, context=context) as response:  # noqa: S310 (our own URL)
            if response.status == 200:
                return
            raise SystemExit(f"unhealthy: {url} answered {response.status}")
    except OSError as exc:  # URLError and timeouts are OSErrors
        raise SystemExit(f"unhealthy: {url}: {exc}") from exc


def read_password(from_stdin: bool, confirm: bool = True) -> str:
    if from_stdin:
        return sys.stdin.readline().rstrip("\r\n")
    password = getpass.getpass("Password: ")
    if confirm and getpass.getpass("Repeat password: ") != password:
        raise SystemExit("The passwords do not match.")
    return password


def users_command(args: argparse.Namespace) -> None:
    auth = AuthStore(prepare_data_dir(data_dir()) / "auth.db")
    try:
        if args.action == "list":
            for u in auth.list_users():
                last = datetime.fromtimestamp(u["last_login_at"], timezone.utc).isoformat(timespec="seconds") if u["last_login_at"] else "never"
                print(f"{u['username']:<24} {u['role']:<9} {'disabled' if u['disabled'] else 'enabled':<9} last login: {last}")
        elif args.action == "add":
            auth.create_user(args.name, read_password(args.password_stdin), args.role)
            print(f"Created {args.role} {args.name.strip().lower()!r}.")
        elif args.action == "passwd":
            user = auth.get_user_by_name(args.name)
            auth.update_user(user["id"], password=read_password(args.password_stdin))  # also signs them out everywhere
            print(f"Password changed for {user['username']!r}; their sessions were closed.")
    except GatewayError as exc:
        raise SystemExit(f"error: {exc.message}") from exc
    finally:
        auth.close()


def main(argv: list[str] | None = None) -> None:
    logging.basicConfig(level=os.environ.get("HAPGW_LOG", "INFO"), format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    parser = argparse.ArgumentParser(prog="hap-gateway", description="Headless HomeKit controller with an HTTP API.")
    sub = parser.add_subparsers(dest="command")
    sub.add_parser("serve", help="run the gateway (default)")
    sub.add_parser("healthcheck", help="exit 0 if the running gateway answers on its configured address")
    users = sub.add_parser("users", help="manage accounts without the UI")
    actions = users.add_subparsers(dest="action", required=True)
    actions.add_parser("list")
    add = actions.add_parser("add")
    add.add_argument("name")
    add.add_argument("--role", choices=sorted(ROLE_SCOPES), default="admin")
    add.add_argument("--password-stdin", action="store_true", help="read the password from stdin (for scripts)")
    passwd = actions.add_parser("passwd")
    passwd.add_argument("name")
    passwd.add_argument("--password-stdin", action="store_true")
    args = parser.parse_args(argv)
    if args.command == "users":
        users_command(args)
    elif args.command == "healthcheck":
        healthcheck()
    else:
        serve()


if __name__ == "__main__":
    main()
