"""Raw mDNS browse of HAP services, no filtering (diagnostic)."""
import asyncio, sys
from zeroconf import ServiceStateChange
from zeroconf.asyncio import AsyncServiceBrowser, AsyncZeroconf, AsyncServiceInfo

async def main(seconds):
    azc = AsyncZeroconf()
    found = {}
    def on_change(zeroconf, service_type, name, state_change):
        if state_change is not ServiceStateChange.Removed:
            found[name] = service_type
    types = ["_hap._tcp.local.", "_hap._udp.local.", "_homekit._tcp.local."]
    browser = AsyncServiceBrowser(azc.zeroconf, types, handlers=[on_change])
    await asyncio.sleep(seconds)
    for name, st in found.items():
        info = AsyncServiceInfo(st, name)
        await info.async_request(azc.zeroconf, 3000)
        props = {k.decode(): (v.decode(errors="replace") if v else None) for k, v in info.properties.items()}
        print(name, info.parsed_addresses(), info.port, "sf=", props.get("sf"), "ci=", props.get("ci"), "id=", props.get("id"))
    if not found:
        print("no _hap/_homekit services seen at all")
    await browser.async_cancel(); await azc.async_close()

asyncio.run(main(float(sys.argv[1]) if len(sys.argv) > 1 else 10))
