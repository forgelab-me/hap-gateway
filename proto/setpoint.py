"""Step 4 - write test: change the thermostat's target temperature, read it back, then restore it.

    python proto/setpoint.py [alias] [new-value]

aid=1 / iid=20 is HAP TargetTemperature (0x35) on the ecobee thermostat accessory (see dump.txt).
The original value is always restored (finally block), even if the write or the read-back fails.
"""
import asyncio
import sys

from _common import DATA_FILE, open_controller

AID, IID = 1, 20


async def read(pairing) -> float:
    result = await pairing.get_characteristics([(AID, IID)])
    return result[(AID, IID)]["value"]


async def main(alias: str, new_value: float) -> None:
    async with open_controller() as controller:
        controller.load_data(DATA_FILE)
        pairing = controller.aliases[alias]

        events = []
        pairing.dispatcher_connect(lambda update: events.append(update))
        await pairing.subscribe([(AID, IID)])

        original = await read(pairing)
        print(f"original target temperature: {original}")
        try:
            await pairing.put_characteristics([(AID, IID, new_value)])
            print(f"wrote {new_value}")
            await asyncio.sleep(3)
            print(f"read back: {await read(pairing)}")
        finally:
            await pairing.put_characteristics([(AID, IID, original)])
            print(f"restored {original}")
            await asyncio.sleep(3)
            print(f"read back after restore: {await read(pairing)}")
        print(f"events received ({len(events)}):")
        for e in events:
            print("  ", e)


if __name__ == "__main__":
    asyncio.run(main(sys.argv[1] if len(sys.argv) > 1 else "ecobee",
                     float(sys.argv[2]) if len(sys.argv) > 2 else 22.5))
