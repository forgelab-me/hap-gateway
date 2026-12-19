"""Step 3 - read everything a paired accessory exposes, then listen for pushed events.

    python proto/dump.py [alias] [listen-seconds]

Prints every service / characteristic with its value and permissions. This is what tells us what
the ecobee really exposes over HomeKit (current/target temperature, mode, humidity, ...), and
whether the temperature is rounded. Then subscribes to every notifiable characteristic and prints
events for the given number of seconds (change the setpoint on the thermostat to see them).
"""
import asyncio
import os
import sys

from _common import DATA_FILE, open_controller


async def main(alias: str, listen: float) -> None:
    async with open_controller() as controller:
        controller.load_data(DATA_FILE)
        if alias not in controller.aliases:
            raise SystemExit(f"No pairing named {alias!r}. Known: {list(controller.aliases)}")
        pairing = controller.aliases[alias]

        accessories = await pairing.list_accessories_and_characteristics()
        notifiable = []
        for acc in accessories:
            print(f"\n=== accessory aid={acc['aid']}")
            for svc in acc["services"]:
                print(f"  service {svc['type']} (iid={svc['iid']})")
                for ch in svc["characteristics"]:
                    perms = ",".join(ch.get("perms", []))
                    unit = ch.get("unit", "")
                    print(
                        f"    - {ch['type']} iid={ch['iid']} value={ch.get('value')!r} {unit} "
                        f"format={ch.get('format')} perms=[{perms}]"
                        + (f" step={ch['minStep']}" if "minStep" in ch else "")
                        + (f" range=[{ch.get('minValue')},{ch.get('maxValue')}]" if "minValue" in ch else "")
                    )
                    if "ev" in ch.get("perms", []):
                        notifiable.append((acc["aid"], ch["iid"]))

        if listen <= 0:
            return

        def on_event(update):
            print("EVENT", update)

        pairing.dispatcher_connect(on_event)
        await pairing.subscribe(notifiable)
        print(f"\nSubscribed to {len(notifiable)} characteristics; listening {listen:.0f}s ...")
        await asyncio.sleep(listen)


if __name__ == "__main__":
    asyncio.run(main(sys.argv[1] if len(sys.argv) > 1 else "thermostat",
                     float(sys.argv[2]) if len(sys.argv) > 2 else 60))
