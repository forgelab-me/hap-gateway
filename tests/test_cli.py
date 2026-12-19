import io
import logging
import sys
import tempfile

import pytest

from hap_gateway import __main__ as cli
from hap_gateway import auth

PW = "correct horse battery"


@pytest.fixture(autouse=True)
def isolated(monkeypatch, tmp_path):
    monkeypatch.setattr(auth, "SCRYPT_N", 2**4)
    monkeypatch.setenv("HAPGW_DATA", str(tmp_path))
    return tmp_path


def run(monkeypatch, *argv, stdin=""):
    monkeypatch.setattr(sys, "stdin", io.StringIO(stdin))
    cli.main(list(argv))


def test_add_list_and_passwd_roundtrip(monkeypatch, capsys, isolated):
    run(monkeypatch, "users", "add", "Root", "--password-stdin", stdin=PW + "\n")
    run(monkeypatch, "users", "list")
    out = capsys.readouterr().out
    assert "Created admin 'root'" in out and "root" in out and "admin" in out and "never" in out
    run(monkeypatch, "users", "passwd", "root", "--password-stdin", stdin="a different long password\n")
    store = auth.AuthStore(isolated / "auth.db")
    assert store.verify_login("root", "a different long password")
    store.close()


def test_errors_exit_cleanly_without_traceback(monkeypatch):
    with pytest.raises(SystemExit) as weak:
        run(monkeypatch, "users", "add", "bob", "--password-stdin", stdin="short\n")
    assert "at least" in str(weak.value)
    with pytest.raises(SystemExit) as missing:
        run(monkeypatch, "users", "passwd", "ghost", "--password-stdin", stdin=PW + "\n")
    assert "no user named" in str(missing.value)


def test_load_token_prefers_env_then_persists_a_generated_one(monkeypatch, isolated):
    monkeypatch.delenv("HAPGW_TOKEN", raising=False)
    first = cli.load_token(isolated)
    assert len(first) >= 40 and cli.load_token(isolated) == first  # stable across restarts
    monkeypatch.setenv("HAPGW_TOKEN", "from-env")
    assert cli.load_token(isolated) == "from-env"


# --- data directory --------------------------------------------------------------------------------------------

def test_a_usable_data_directory_is_created_on_demand(isolated):
    target = isolated / "nested" / "data"
    assert cli.prepare_data_dir(target) == target and target.is_dir()


def test_an_unwritable_data_directory_gets_an_actionable_message_not_a_sqlite_traceback(monkeypatch, isolated):
    def refuse(*args, **kwargs):
        raise PermissionError(13, "Permission denied")
    monkeypatch.setattr(tempfile, "TemporaryFile", refuse)
    with pytest.raises(SystemExit) as exc:
        cli.prepare_data_dir(isolated)
    message = str(exc.value)
    assert "not writable" in message and str(isolated) in message and "chown 10001" in message and "named volume" in message


def test_a_data_path_that_is_a_file_is_refused_cleanly(isolated):
    blocker = isolated / "afile"
    blocker.write_text("x")
    with pytest.raises(SystemExit) as exc:
        cli.prepare_data_dir(blocker)
    assert "not writable" in str(exc.value)


def test_an_existing_database_the_user_cannot_write_is_named(monkeypatch, isolated):
    (isolated / "auth.db").write_bytes(b"")
    monkeypatch.setattr(cli.os, "access", lambda path, mode: False)
    with pytest.raises(SystemExit) as exc:
        cli.prepare_data_dir(isolated)
    assert "auth.db" in str(exc.value) and "cannot read and write" in str(exc.value)


def test_the_cli_commands_check_the_directory_too(monkeypatch, isolated):
    monkeypatch.setattr(tempfile, "TemporaryFile", lambda *a, **k: (_ for _ in ()).throw(PermissionError(13, "Permission denied")))
    with pytest.raises(SystemExit) as exc:
        run(monkeypatch, "users", "list")
    assert "not writable" in str(exc.value)


def test_a_container_without_a_mounted_data_volume_is_warned_about(monkeypatch, isolated, caplog):
    monkeypatch.setenv("HAPGW_IN_CONTAINER", "1")
    monkeypatch.setattr(cli.os.path, "ismount", lambda p: False)
    with caplog.at_level(logging.WARNING, logger="hap_gateway"):
        cli.prepare_data_dir(isolated)
    assert "not a mounted volume" in caplog.text
    caplog.clear()
    monkeypatch.setattr(cli.os.path, "ismount", lambda p: True)
    with caplog.at_level(logging.WARNING, logger="hap_gateway"):
        cli.prepare_data_dir(isolated)
    assert "not a mounted volume" not in caplog.text
    caplog.clear()
    monkeypatch.delenv("HAPGW_IN_CONTAINER")  # outside a container the directory is just a directory
    monkeypatch.setattr(cli.os.path, "ismount", lambda p: False)
    with caplog.at_level(logging.WARNING, logger="hap_gateway"):
        cli.prepare_data_dir(isolated)
    assert "not a mounted volume" not in caplog.text


# --- healthcheck -----------------------------------------------------------------------------------------------

@pytest.mark.parametrize("host, expected", [
    (None, "http://127.0.0.1:8480/healthz"),
    ("0.0.0.0", "http://127.0.0.1:8480/healthz"),
    ("127.0.0.2", "http://127.0.0.2:8480/healthz"),
    ("192.0.2.5", "http://192.0.2.5:8480/healthz"),
    ("::", "http://[::1]:8480/healthz"),
    ("fe80::1", "http://[fe80::1]:8480/healthz"),
    ("localhost", "http://localhost:8480/healthz"),
])
def test_healthcheck_follows_the_listen_address(monkeypatch, host, expected):
    monkeypatch.delenv("HAPGW_PORT", raising=False)
    if host is None:
        monkeypatch.delenv("HAPGW_HOST", raising=False)
    else:
        monkeypatch.setenv("HAPGW_HOST", host)
    assert cli.health_url() == expected


def test_healthcheck_follows_the_port(monkeypatch):
    monkeypatch.setenv("HAPGW_PORT", "9000")
    monkeypatch.delenv("HAPGW_HOST", raising=False)
    assert cli.health_url() == "http://127.0.0.1:9000/healthz"


def test_healthcheck_succeeds_against_a_live_server_and_fails_when_nothing_listens(monkeypatch):
    import http.server
    import threading

    class Ok(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"{}")

        def log_message(self, *args):
            pass

    server = http.server.HTTPServer(("127.0.0.1", 0), Ok)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    monkeypatch.setenv("HAPGW_HOST", "127.0.0.1")
    monkeypatch.setenv("HAPGW_PORT", str(server.server_port))
    try:
        run(monkeypatch, "healthcheck")  # returns normally
    finally:
        server.shutdown()
        server.server_close()
    with pytest.raises(SystemExit) as down:  # the port is now closed
        run(monkeypatch, "healthcheck")
    assert "unhealthy" in str(down.value)


# --- TLS -------------------------------------------------------------------------------------------------------

@pytest.fixture
def pem_pair(tmp_path):
    """A self-signed certificate for localhost and its key, as PEM files (what a certificate secret provides)."""
    from datetime import datetime, timedelta, timezone

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    now = datetime.now(timezone.utc)
    cert = (
        x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
        .serial_number(x509.random_serial_number()).not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(days=1))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost")]), critical=False)
        .sign(key, hashes.SHA256())
    )
    cert_pem = cert.public_bytes(serialization.Encoding.PEM)
    key_pem = key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )
    cert_path, key_path, both_path = tmp_path / "tls.crt", tmp_path / "tls.key", tmp_path / "both.pem"
    cert_path.write_bytes(cert_pem)
    key_path.write_bytes(key_pem)
    both_path.write_bytes(cert_pem + key_pem)
    return cert_path, key_path, both_path


@pytest.fixture(autouse=True)
def no_tls_by_default(monkeypatch):
    monkeypatch.delenv("HAPGW_TLS_CERT", raising=False)
    monkeypatch.delenv("HAPGW_TLS_KEY", raising=False)


def test_without_a_certificate_the_gateway_serves_plain_http():
    assert cli.tls_settings() == {}


def test_a_certificate_and_its_key_are_handed_to_uvicorn(monkeypatch, pem_pair):
    cert, key, _ = pem_pair
    monkeypatch.setenv("HAPGW_TLS_CERT", str(cert))
    monkeypatch.setenv("HAPGW_TLS_KEY", str(key))
    assert cli.tls_settings() == {"ssl_certfile": str(cert), "ssl_keyfile": str(key)}


def test_a_single_file_holding_both_the_certificate_and_the_key_is_enough(monkeypatch, pem_pair):
    _, _, both = pem_pair
    monkeypatch.setenv("HAPGW_TLS_CERT", str(both))
    assert cli.tls_settings() == {"ssl_certfile": str(both)}


def test_a_key_without_a_certificate_is_refused(monkeypatch, pem_pair):
    monkeypatch.setenv("HAPGW_TLS_KEY", str(pem_pair[1]))
    with pytest.raises(SystemExit) as exc:
        cli.tls_settings()
    assert "HAPGW_TLS_KEY is set but HAPGW_TLS_CERT is not" in str(exc.value)


def test_a_missing_tls_file_is_named(monkeypatch, pem_pair, tmp_path):
    monkeypatch.setenv("HAPGW_TLS_CERT", str(pem_pair[0]))
    monkeypatch.setenv("HAPGW_TLS_KEY", str(tmp_path / "nope.key"))
    with pytest.raises(SystemExit) as exc:
        cli.tls_settings()
    assert "HAPGW_TLS_KEY" in str(exc.value) and "nope.key" in str(exc.value)


def test_a_key_that_does_not_match_the_certificate_is_refused_with_a_sentence(monkeypatch, pem_pair, tmp_path):
    cert, _, both = pem_pair
    other_key = tmp_path / "other.key"
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    other_key.write_bytes(ec.generate_private_key(ec.SECP256R1()).private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    monkeypatch.setenv("HAPGW_TLS_CERT", str(cert))
    monkeypatch.setenv("HAPGW_TLS_KEY", str(other_key))
    with pytest.raises(SystemExit) as exc:
        cli.tls_settings()
    assert "cannot load the TLS certificate" in str(exc.value) and "must match" in str(exc.value)


def test_a_file_that_is_not_pem_is_refused_with_a_sentence(monkeypatch, tmp_path):
    junk = tmp_path / "junk.pem"
    junk.write_text("not a certificate")
    monkeypatch.setenv("HAPGW_TLS_CERT", str(junk))
    with pytest.raises(SystemExit) as exc:
        cli.tls_settings()
    assert "cannot load the TLS certificate" in str(exc.value)


def test_the_healthcheck_url_is_https_when_a_certificate_is_configured(monkeypatch, pem_pair):
    monkeypatch.delenv("HAPGW_HOST", raising=False)
    monkeypatch.delenv("HAPGW_PORT", raising=False)
    monkeypatch.setenv("HAPGW_TLS_CERT", str(pem_pair[0]))
    assert cli.health_url() == "https://127.0.0.1:8480/healthz"


def test_healthcheck_reaches_a_tls_server_whose_certificate_is_not_for_the_dialled_address(monkeypatch, pem_pair):
    """The certificate says localhost, the check dials 127.0.0.1 (and a renewed or private-CA certificate is
    not trusted by the image either): the check must still pass, and still fail when nothing listens."""
    import http.server
    import ssl
    import threading

    cert, key, _ = pem_pair

    class Ok(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"{}")

        def log_message(self, *args):
            pass

    server = http.server.HTTPServer(("127.0.0.1", 0), Ok)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, key)
    server.socket = context.wrap_socket(server.socket, server_side=True)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    monkeypatch.setenv("HAPGW_HOST", "127.0.0.1")
    monkeypatch.setenv("HAPGW_PORT", str(server.server_port))
    monkeypatch.setenv("HAPGW_TLS_CERT", str(cert))
    try:
        run(monkeypatch, "healthcheck")  # returns normally
    finally:
        server.shutdown()
        server.server_close()
    with pytest.raises(SystemExit) as down:
        run(monkeypatch, "healthcheck")
    assert "unhealthy" in str(down.value)
