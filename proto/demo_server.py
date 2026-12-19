"""Run the real API + UI against a fake accessory (no network, no hardware) to try the admin UI.

    python proto/demo_server.py          # http://127.0.0.1:8490/ui/  token: demo

A thermostat temperature changes every few seconds (live events); pairing succeeds with code 12345678;
one discovered device has a hostile name to check the UI never renders API data as HTML.
"""
import asyncio
import os
import sys
import tempfile
from pathlib import Path

import uvicorn

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tests"))
from conftest import FakePairing  # noqa: E402

from hap_gateway.api import create_app  # noqa: E402
from hap_gateway.gateway import BadRequest, Gateway, Session  # noqa: E402


class Demo(Gateway):
    async def pair(self, device_id, setup_code, alias):
        await asyncio.sleep(2)
        if "".join(c for c in setup_code if c.isdigit()) != "12345678":
            raise BadRequest("wrong setup code")
        p = FakePairing()
        p.pairing_data["AccessoryPairingID"] = device_id.upper()
        s = Session(alias, p, self._publish)
        await s._refresh()
        self.sessions[alias] = s
        self._services = {k: v for k, v in self._services.items()}
        for v in self._services.values():
            if v["device_id"] == device_id.lower():
                v["paired_to_a_controller"] = True
        return s.summary()

    async def unpair(self, alias, force=False):
        self.session(alias)
        del self.sessions[alias]


async def ticker(pairing):
    t = 22.0
    while True:
        await asyncio.sleep(3)
        t = round(t + 0.1, 1) if t < 23 else 21.5
        pairing.push({(1, 19): {"value": t}})


def build() -> Gateway:
    gw = Demo(Path(tempfile.mkdtemp()))
    pairing = FakePairing()
    session = Session("ecobee", pairing, gw._publish)
    gw.sessions["ecobee"] = session
    gw._services = {
        "a": {"device_id": "aa:bb:cc:dd:ee:ff", "name": "My Thermostat", "category": "thermostat", "model": "EB-STATE5",
              "addresses": ["192.0.2.10"], "port": 37340, "transport": "ip", "paired_to_a_controller": True},
        "b": {"device_id": "11:22:33:44:55:66", "name": "Smart Plug", "category": "outlet", "model": "P1",
              "addresses": ["192.0.2.20"], "port": 51827, "transport": "ip", "paired_to_a_controller": False},
        "c": {"device_id": "66:55:44:33:22:11", "name": "<b onmouseover=alert(1)>Evil</b><img src=x onerror=alert(2)>",
              "category": "bridge", "model": None, "addresses": ["192.0.2.30"], "port": 21064, "transport": "ip",
              "paired_to_a_controller": True},
    }

    async def start():
        session._unsubscribe = [pairing.dispatcher_connect(session._on_update)]
        await session._refresh()
        asyncio.create_task(ticker(pairing))

    gw.start = start  # type: ignore[method-assign]
    gw.stop = lambda: asyncio.sleep(0)  # type: ignore[method-assign]
    return gw


if __name__ == "__main__":
    uvicorn.run(create_app(build(), "demo", manage_lifecycle=True), host="127.0.0.1", port=int(os.environ.get("PORT", "8490")), log_level="warning")
