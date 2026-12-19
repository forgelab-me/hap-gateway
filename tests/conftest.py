"""Test doubles: a fake aiohomekit pairing exposing a small thermostat, so no network or device is needed."""
from __future__ import annotations

import pytest

from hap_gateway.gateway import Gateway, Session

INFO = "0000003E-0000-1000-8000-0026BB765291"
THERMOSTAT = "0000004A-0000-1000-8000-0026BB765291"


def raw_accessories() -> list[dict]:
    """Shaped like aiohomekit's list_accessories_and_characteristics() (values from a real ecobee dump)."""
    return [
        {
            "aid": 1,
            "services": [
                {
                    "iid": 1,
                    "type": INFO,
                    "characteristics": [
                        {"iid": 2, "type": "00000023-0000-1000-8000-0026BB765291", "value": "My Thermostat", "perms": ["pr"], "format": "string"},
                        {"iid": 3, "type": "00000020-0000-1000-8000-0026BB765291", "value": "ecobee Inc.", "perms": ["pr"], "format": "string"},
                    ],
                },
                {
                    "iid": 16,
                    "type": THERMOSTAT,
                    "primary": True,
                    "characteristics": [
                        {"iid": 19, "type": "00000011-0000-1000-8000-0026BB765291", "value": 22.1, "perms": ["pr", "ev"], "format": "float", "unit": "celsius", "minValue": 0, "maxValue": 40.0, "minStep": 0.1},
                        {"iid": 20, "type": "00000035-0000-1000-8000-0026BB765291", "value": 22.0, "perms": ["pr", "pw", "ev"], "format": "float", "unit": "celsius", "minValue": 7.2, "maxValue": 33.3, "minStep": 0.1},
                        {"iid": 18, "type": "00000033-0000-1000-8000-0026BB765291", "value": 1, "perms": ["pr", "pw", "ev"], "format": "uint8", "minValue": 0, "maxValue": 3, "minStep": 1, "valid-values": [0, 1, 2, 3]},
                        {"iid": 41, "type": "1621F556-1367-443C-AF19-82AF018E99DE", "value": "next", "perms": ["pr", "pw"], "format": "string"},
                    ],
                },
            ],
        }
    ]


class FakePairing:
    def __init__(self) -> None:
        self.pairing_data = {"AccessoryPairingID": "AA:BB:CC:DD:EE:FF", "iOSPairingId": "me"}
        self.id = "aa:bb:cc:dd:ee:ff"
        self.listeners: list = []
        self.writes: list = []
        self.reject_writes = False
        self.live_value = 22.1
        self.subscribed: list = []
        self.removed = False

    async def list_accessories_and_characteristics(self):
        return raw_accessories()

    async def subscribe(self, chars):
        self.subscribed = list(chars)

    async def get_characteristics(self, chars):
        return {(aid, iid): {"value": self.live_value} for aid, iid in chars}

    async def put_characteristics(self, chars):
        self.writes.append(list(chars))
        if self.reject_writes:
            return {(aid, iid): {"status": -70404, "description": "READ_ONLY"} for aid, iid, _ in chars}
        return {}

    async def remove_pairing(self, pairing_id):
        self.removed = True

    async def close(self):
        pass

    def dispatcher_connect(self, cb):
        self.listeners.append(cb)
        return lambda: self.listeners.remove(cb)

    def dispatcher_availability_changed(self, cb):
        return lambda: None

    def dispatcher_connect_config_changed(self, cb):
        return lambda: None

    def push(self, update):
        for cb in list(self.listeners):
            cb(update)


@pytest.fixture
def pairing() -> FakePairing:
    return FakePairing()


@pytest.fixture
async def session(pairing, tmp_path):
    """A loaded Session (refreshed once, background loop not running)."""
    events: list = []
    s = Session("ecobee", pairing, events.append)
    s.events = events  # type: ignore[attr-defined]
    s._unsubscribe = [pairing.dispatcher_connect(s._on_update)]
    await s._refresh()
    return s


@pytest.fixture
def gateway(session, tmp_path) -> Gateway:
    gw = Gateway(tmp_path)
    gw.sessions["ecobee"] = session
    session._publish = gw._publish  # route session events through the gateway bus
    return gw
