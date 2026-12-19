"""Shared setup for the prototype scripts.

aiohomekit does not run mDNS itself: its Controller must be handed an AsyncZeroconf instance
that already has a service browser on the HAP service types (Home Assistant does this for it).
"""
import os
from contextlib import asynccontextmanager

from aiohomekit import Controller
from zeroconf import ServiceStateChange
from zeroconf.asyncio import AsyncServiceBrowser, AsyncZeroconf

DATA_FILE = os.path.join(os.path.dirname(__file__), "..", "data", "pairings.json")
HAP_TYPES = ["_hap._tcp.local.", "_hap._udp.local."]


def _noop(**_kwargs: object) -> None:  # browser needs a handler; aiohomekit reads the zeroconf cache
    pass


@asynccontextmanager
async def open_controller():
    azc = AsyncZeroconf()
    browser = AsyncServiceBrowser(azc.zeroconf, HAP_TYPES, handlers=[_noop])
    try:
        async with Controller(async_zeroconf_instance=azc) as controller:
            yield controller
    finally:
        await browser.async_cancel()
        await azc.async_close()
