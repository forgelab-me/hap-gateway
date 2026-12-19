"""Step 2 - pair with an accessory (one-time) and store the long-term keys.

    python proto/pair.py <device-id> <pin> [alias]

<device-id> comes from discover.py; <pin> is the 8-digit setup code shown on the thermostat
(format XXX-XX-XXX, dashes optional here). Pairing data is written to data/pairings.json -
that file holds the controller's private key: it is the whole "state" of the gateway.
"""
import asyncio
import os
import re
import sys

from _common import DATA_FILE, open_controller


def normalize_pin(pin: str) -> str:
    digits = re.sub(r"\D", "", pin)
    if len(digits) != 8:
        raise SystemExit(f"Setup code must have 8 digits, got {len(digits)}")
    return f"{digits[:3]}-{digits[3:5]}-{digits[5:]}"


async def main(device_id: str, pin: str, alias: str) -> None:
    async with open_controller() as controller:
        controller.load_data(DATA_FILE)
        discovery = await controller.async_find(device_id, timeout=30)
        print(f"Found {discovery.description.name!r}, paired={discovery.paired}")
        if discovery.paired:
            raise SystemExit("Accessory is already paired to a controller - remove it there first.")
        finish = await discovery.async_start_pairing(alias)
        pairing = await finish(normalize_pin(pin))
        controller.aliases[alias] = pairing
        controller.save_data(DATA_FILE)
        print(f"Paired. Keys saved to {os.path.normpath(DATA_FILE)}")


if __name__ == "__main__":
    if len(sys.argv) < 3:
        raise SystemExit(__doc__)
    asyncio.run(main(sys.argv[1], sys.argv[2], sys.argv[3] if len(sys.argv) > 3 else "thermostat"))
