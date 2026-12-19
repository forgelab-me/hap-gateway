import pytest
from fastapi.testclient import TestClient

from hap_gateway.api import create_app

TOKEN = "t0ken-for-tests"
AUTH = {"Authorization": f"Bearer {TOKEN}"}
CHAR = "/v1/pairings/ecobee/accessories/1/characteristics/20"


@pytest.fixture
def client(gateway):
    return TestClient(create_app(gateway, TOKEN))


def test_healthz_is_open_and_minimal(client):
    assert client.get("/healthz").json() == {"status": "ok"}


@pytest.mark.parametrize("headers", [{}, {"Authorization": "Bearer nope"}, {"Authorization": "Basic abc"}])
def test_v1_requires_the_token(client, headers):
    r = client.get("/v1/pairings", headers=headers)
    assert r.status_code == 401 and r.headers["www-authenticate"] == "Bearer"
    assert r.json()["error"]["code"] == "unauthorized"


def test_pairings_and_accessories(client):
    p = client.get("/v1/pairings", headers=AUTH).json()
    assert p[0]["alias"] == "ecobee" and p[0]["available"] is True and p[0]["name"] == "My Thermostat"
    accs = client.get("/v1/accessories", headers=AUTH).json()
    assert accs[0]["pairing"] == "ecobee" and accs[0]["services"][1]["type"] == "thermostat"
    assert client.get("/v1/accessories?pairing=missing", headers=AUTH).status_code == 404


def test_read_cached_and_live(client, pairing):
    pairing.live_value = 20.4
    assert client.get(CHAR, headers=AUTH).json()["value"] == 22.0
    assert client.get(CHAR + "?live=true", headers=AUTH).json()["value"] == 20.4


def test_write_ok(client, pairing):
    r = client.put(CHAR, json={"value": 22.5}, headers=AUTH)
    assert r.status_code == 200 and r.json()["value"] == 22.5
    assert pairing.writes == [[(1, 20, 22.5)]]


@pytest.mark.parametrize(
    "path,body,status,code",
    [
        (CHAR, {"value": 99}, 422, "invalid_value"),
        (CHAR, {}, 422, None),  # pydantic: value is required
        ("/v1/pairings/ecobee/accessories/1/characteristics/19", {"value": 20}, 403, "forbidden"),
        ("/v1/pairings/ecobee/accessories/1/characteristics/999", {"value": 1}, 404, "not_found"),
        ("/v1/pairings/nope/accessories/1/characteristics/20", {"value": 21}, 404, "not_found"),
    ],
)
def test_write_errors(client, path, body, status, code):
    r = client.put(path, json=body, headers=AUTH)
    assert r.status_code == status
    if code:
        assert r.json()["error"]["code"] == code


def test_accessory_refusal_is_502(client, pairing):
    pairing.reject_writes = True
    r = client.put(CHAR, json={"value": 22.5}, headers=AUTH)
    assert r.status_code == 502 and r.json()["error"]["code"] == "accessory_error"


def test_pair_validates_input_before_touching_the_network(client):
    base = {"device_id": "11:22:33:44:55:66", "alias": "x"}
    assert client.post("/v1/pairings", json={**base, "setup_code": "123"}, headers=AUTH).status_code == 400
    assert client.post("/v1/pairings", json={**base, "alias": "Bad Alias", "setup_code": "12345678"}, headers=AUTH).status_code == 400
    r = client.post("/v1/pairings", json={**base, "alias": "ecobee", "setup_code": "123-45-678"}, headers=AUTH)
    assert r.status_code == 409  # alias already used


def test_unknown_pairing_events_is_404(client):
    assert client.get("/v1/events?pairing=nope", headers=AUTH).status_code == 404


async def test_events_reach_gateway_subscribers(gateway, pairing):
    queue = gateway.subscribe()
    pairing.push({(1, 20): {"value": 24.0}})
    event = queue.get_nowait()
    assert event["value"] == 24.0 and event["pairing"] == "ecobee"
    gateway.unsubscribe(queue)


async def test_slow_subscriber_drops_oldest_instead_of_blocking(gateway):
    queue = gateway.subscribe()
    for i in range(1005):
        gateway._publish({"pairing": "ecobee", "n": i})
    assert queue.qsize() == 1000 and queue.get_nowait()["n"] == 5


def test_ui_is_served_without_token_with_strict_csp(client):
    r = client.get("/ui/")
    assert r.status_code == 200 and "text/html" in r.headers["content-type"]
    csp = r.headers["content-security-policy"]
    assert "script-src 'self'" in csp and "unsafe-inline" not in csp and "default-src 'none'" in csp
    assert r.headers["x-content-type-options"] == "nosniff"
    assert client.get("/ui/app.js").status_code == 200 and client.get("/ui/app.css").status_code == 200


def test_ui_has_no_inline_script_or_innerhtml(client):
    html = client.get("/ui/").text
    assert "<script src=\"app.js\">" in html and "onclick=" not in html
    assert "innerHTML" not in client.get("/ui/app.js").text


def test_root_redirects_to_ui_and_api_stays_protected(client):
    r = client.get("/", follow_redirects=False)
    assert r.status_code in (302, 307) and r.headers["location"] == "/ui/"
    assert client.get("/v1/accessories").status_code == 401
