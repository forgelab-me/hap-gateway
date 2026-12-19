"""Step 1 - list HomeKit (HAP over IP) accessories visible on the LAN via mDNS.

    python proto/discover.py [seconds]

Prints name, device id, address, category and whether it is already paired to a controller
(an accessory that shows paired=True must be reset / removed from its current controller first).
"""
import asyncio
import sys

from _common import open_controller


async def main(seconds: float) -> None:
    async with open_controller() as controller:
        print(f"Discovering for {seconds:.0f}s (transports: {[t.name for t in controller.transports]}) ...")
        seen = {}
        deadline = asyncio.get_running_loop().time() + seconds
        # async_discover yields as devices are found; bound it with our own deadline.
        async def collect():
            async for d in controller.async_discover():
                seen[d.description.id] = d
        try:
            await asyncio.wait_for(collect(), timeout=seconds)
        except asyncio.TimeoutError:
            pass
        if not seen:
            print("Nothing found. Check: same LAN/VLAN, mDNS not blocked, VPN off.")
        for d in seen.values():
            desc = d.description
            print(
                f"- {desc.name!r}  id={desc.id}  category={desc.category.name}  "
                f"paired={d.paired}  config_num={desc.config_num}  "
                f"addr={getattr(desc, 'address', '?')}:{getattr(desc, 'port', '?')}"
            )


if __name__ == "__main__":
    asyncio.run(main(float(sys.argv[1]) if len(sys.argv) > 1 else 15))
