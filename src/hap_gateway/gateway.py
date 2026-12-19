"""The gateway core: owns the HomeKit controller, one long-lived session per pairing, and an event bus.

The only persistent state is ``<data_dir>/pairings.json`` (the controller's long-term keys, written by
aiohomekit). Everything else - accessory tree, current values - is rebuilt from the accessories on start.
"""
from __future__ import annotations

import asyncio
import logging
import re
from contextlib import AsyncExitStack
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from aiohomekit import Controller
from aiohomekit.exceptions import (
    AccessoryDisconnectedError,
    AccessoryNotFoundError,
    AlreadyPairedError,
    AuthenticationError,
    BackoffError,
    BusyError,
    HomeKitException,
    MaxPeersError,
    MaxTriesError,
    UnavailableError,
)
from aiohomekit.model.categories import Categories
from zeroconf import IPVersion, ServiceStateChange
from zeroconf.asyncio import AsyncServiceBrowser, AsyncServiceInfo, AsyncZeroconf

from .errors import (  # noqa: F401 - re-exported for callers that import them from here
    GatewayError,
    BadRequest,
    Forbidden,
    NotFound,
    Conflict,
    InvalidInput,
    RateLimited,
    UpstreamError,
    AccessoryUnavailable,
)
from .model import (
    InvalidValue,
    coerce_value,
    index_characteristics,
    normalize_accessories,
)

log = logging.getLogger(__name__)

HAP_TYPES = ["_hap._tcp.local.", "_hap._udp.local."]
ALIAS_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,31}$")
REFRESH_INTERVAL = 300.0  # safety-net full re-read; normal updates arrive as pushed events
PAIRING_LOOKUP_TIMEOUT = 30.0


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _wrap(exc: HomeKitException) -> GatewayError:
    if isinstance(exc, AccessoryDisconnectedError):
        return AccessoryUnavailable(str(exc))
    return UpstreamError(f"{type(exc).__name__}: {exc}")


# ------------------------------------------------------------------------------------- session


class Session:
    """One paired accessory: keeps the connection alive, caches its tree and values, emits events."""

    def __init__(self, alias: str, pairing: Any, publish) -> None:
        self.alias = alias
        self.pairing = pairing
        self._publish = publish
        self.accessories: list[dict[str, Any]] = []
        self._index: dict[tuple[int, int], dict[str, Any]] = {}
        self.available = False
        self.last_error: str | None = "not connected yet"
        self.updated_at: str | None = None
        self._wake = asyncio.Event()
        self._task: asyncio.Task | None = None
        self._unsubscribe: list = []

    # -- lifecycle

    def start(self) -> None:
        p = self.pairing
        self._unsubscribe = [
            p.dispatcher_connect(self._on_update),
            p.dispatcher_availability_changed(self._on_availability),
            p.dispatcher_connect_config_changed(lambda _num: self._wake.set()),
        ]
        self._task = asyncio.create_task(self._run(), name=f"hap-session-{self.alias}")

    async def stop(self, close: bool = True) -> None:
        if self._task:
            self._task.cancel()
            await asyncio.gather(self._task, return_exceptions=True)
            self._task = None
        for unsub in self._unsubscribe:
            unsub()
        self._unsubscribe = []
        if close:
            try:
                await self.pairing.close()
            except Exception:  # noqa: BLE001 - shutting down, nothing useful to do with it
                log.debug("error closing pairing %s", self.alias, exc_info=True)

    async def _run(self) -> None:
        backoff = 5.0
        while True:
            self._wake.clear()
            try:
                await self._refresh()
                backoff = 5.0
                try:
                    await asyncio.wait_for(self._wake.wait(), REFRESH_INTERVAL)
                except asyncio.TimeoutError:
                    pass
            except asyncio.CancelledError:
                raise
            except Exception as exc:  # noqa: BLE001 - the loop must survive anything and retry
                self.available = False
                self.last_error = f"{type(exc).__name__}: {exc}"
                log.warning("[%s] refresh failed (%s), retrying in %.0fs", self.alias, self.last_error, backoff)
                await asyncio.sleep(backoff)
                backoff = min(backoff * 2, 60.0)

    async def _refresh(self) -> None:
        raw = await self.pairing.list_accessories_and_characteristics()
        accessories = normalize_accessories(raw)
        index = index_characteristics(accessories)
        previous = self._index
        self.accessories, self._index = accessories, index
        self.available, self.last_error, self.updated_at = True, None, _now()
        await self.pairing.subscribe([key for key, ch in index.items() if ch["notifies"]])
        if previous:  # values that changed while we were not looking (missed events, reconnection)
            for key, ch in index.items():
                old = previous.get(key)
                if old is not None and ch["readable"] and old["value"] != ch["value"]:
                    self._emit(key, ch)
        log.info("[%s] connected: %d accessories, %d characteristics", self.alias, len(accessories), len(index))

    # -- events from aiohomekit

    def _on_update(self, update: dict[tuple[int, int], dict[str, Any]]) -> None:
        if not update:  # empty event == the connection was (re)established: re-read everything
            self._wake.set()
            return
        for key, data in update.items():
            ch = self._index.get(key)
            if ch is not None and "value" in data:
                self._set_value(key, ch, data["value"])

    def _on_availability(self, available: bool) -> None:
        self.available = available
        if available:
            self._wake.set()
        else:
            self.last_error = "connection lost"

    def _set_value(self, key: tuple[int, int], ch: dict[str, Any], value: Any) -> None:
        if ch["value"] != value:
            ch["value"] = value
            self.updated_at = _now()
            self._emit(key, ch)

    def _emit(self, key: tuple[int, int], ch: dict[str, Any]) -> None:
        self._publish(
            {
                "pairing": self.alias,
                "aid": key[0],
                "iid": key[1],
                "type": ch["type"],
                "value": ch["value"],
                "ts": _now(),
            }
        )

    # -- operations

    def characteristic(self, aid: int, iid: int) -> dict[str, Any]:
        ch = self._index.get((aid, iid))
        if ch is None:
            raise NotFound(f"no characteristic aid={aid} iid={iid} on pairing {self.alias!r}")
        return ch

    async def read(self, aid: int, iid: int) -> dict[str, Any]:
        ch = self.characteristic(aid, iid)
        if not ch["readable"]:
            raise Forbidden("characteristic is not readable")
        try:
            result = await self.pairing.get_characteristics([(aid, iid)])
        except HomeKitException as exc:
            raise _wrap(exc) from exc
        data = result.get((aid, iid), {})
        if "value" not in data:
            raise UpstreamError(f"accessory refused the read: {data.get('description', data)}")
        self._set_value((aid, iid), ch, data["value"])
        return ch

    async def write(self, aid: int, iid: int, value: Any) -> dict[str, Any]:
        ch = self.characteristic(aid, iid)
        if not ch["writable"]:
            raise Forbidden("characteristic is not writable")
        try:
            value = coerce_value(ch, value)
        except InvalidValue as exc:
            raise InvalidInput(str(exc)) from exc
        try:
            failures = await self.pairing.put_characteristics([(aid, iid, value)])
        except HomeKitException as exc:
            raise _wrap(exc) from exc
        if failures:  # aiohomekit reports HAP-level refusals here instead of raising
            detail = failures.get((aid, iid), failures)
            raise UpstreamError(f"accessory refused the write: {detail}")
        self._set_value((aid, iid), ch, value)
        return ch

    def summary(self) -> dict[str, Any]:
        first = self.accessories[0] if self.accessories else {}
        return {
            "alias": self.alias,
            "device_id": self.pairing.pairing_data.get("AccessoryPairingID"),
            "name": first.get("name"),
            "model": first.get("model"),
            "available": self.available,
            "last_error": self.last_error,
            "updated_at": self.updated_at,
            "accessory_count": len(self.accessories),
        }


# ------------------------------------------------------------------------------------ gateway


class Gateway:
    def __init__(self, data_dir: Path) -> None:
        self.data_dir = Path(data_dir)
        self.pairings_file = self.data_dir / "pairings.json"
        self.sessions: dict[str, Session] = {}
        self._subscribers: set[asyncio.Queue] = set()
        self._services: dict[str, dict[str, Any]] = {}
        self._tasks: set[asyncio.Task] = set()
        self._lock = asyncio.Lock()  # one pairing / unpairing at a time (accessories lock out on retries)
        self._stack = AsyncExitStack()
        self._azc: AsyncZeroconf | None = None
        self._browser: AsyncServiceBrowser | None = None
        self.controller: Controller | None = None

    # -- lifecycle

    async def start(self) -> None:
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self._azc = AsyncZeroconf()
        # aiohomekit needs an mDNS browser on the HAP types to already exist on this Zeroconf instance;
        # we also use it to list what is on the network (including accessories paired elsewhere).
        self._browser = AsyncServiceBrowser(self._azc.zeroconf, HAP_TYPES, handlers=[self._on_service])
        self.controller = Controller(async_zeroconf_instance=self._azc)
        await self._stack.enter_async_context(self.controller)
        self.controller.load_data(str(self.pairings_file))
        for alias, pairing in self.controller.aliases.items():
            self._add_session(alias, pairing)
        log.info("gateway started with %d pairing(s)", len(self.sessions))

    async def stop(self) -> None:
        for session in list(self.sessions.values()):
            await session.stop()
        self.sessions.clear()
        await self._stack.aclose()
        if self._browser:
            await self._browser.async_cancel()
        if self._azc:
            await self._azc.async_close()
        for task in list(self._tasks):
            task.cancel()

    def _add_session(self, alias: str, pairing: Any) -> Session:
        session = Session(alias, pairing, self._publish)
        self.sessions[alias] = session
        session.start()
        return session

    def _save(self) -> None:
        assert self.controller is not None
        self.controller.save_data(str(self.pairings_file))

    # -- mDNS view of the network

    def _on_service(self, zeroconf, service_type: str, name: str, state_change: ServiceStateChange) -> None:
        if state_change is ServiceStateChange.Removed:
            self._services.pop(name, None)
            return
        task = asyncio.ensure_future(self._resolve(zeroconf, service_type, name))
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)

    async def _resolve(self, zeroconf, service_type: str, name: str) -> None:
        info = AsyncServiceInfo(service_type, name)
        if not await info.async_request(zeroconf, 3000):
            return
        props = {
            k.decode(errors="replace"): (v.decode(errors="replace") if v is not None else "")
            for k, v in info.properties.items()
        }
        try:
            category = Categories(int(props.get("ci", "1"))).name.lower()
        except ValueError:
            category = "unknown"
        flags = int(props.get("sf", "0") or 0)
        self._services[name] = {
            "device_id": props.get("id", "").lower(),
            "name": name.removesuffix("." + service_type),
            "category": category,
            "model": props.get("md"),
            "addresses": info.parsed_addresses(IPVersion.V4Only),
            "port": info.port,
            "transport": "ip" if service_type.startswith("_hap._tcp") else "coap",
            # status flag bit 0 set == "not paired": the accessory is open for a first pairing.
            "paired_to_a_controller": not (flags & 1),
        }

    def discovered(self) -> list[dict[str, Any]]:
        managed = {s.pairing.pairing_data.get("AccessoryPairingID", "").lower(): a for a, s in self.sessions.items()}
        out = []
        for item in sorted(self._services.values(), key=lambda s: s["name"].lower()):
            out.append({**item, "pairing": managed.get(item["device_id"])})
        return out

    # -- pairings

    def pairings(self) -> list[dict[str, Any]]:
        return [s.summary() for s in self.sessions.values()]

    def session(self, alias: str) -> Session:
        try:
            return self.sessions[alias]
        except KeyError:
            raise NotFound(f"no pairing named {alias!r}") from None

    async def pair(self, device_id: str, setup_code: str, alias: str) -> dict[str, Any]:
        if not ALIAS_RE.match(alias):
            raise BadRequest("alias must match [a-z0-9][a-z0-9_-]{0,31}")
        digits = re.sub(r"\D", "", setup_code)
        if len(digits) != 8:
            raise BadRequest("the setup code must have 8 digits (XXX-XX-XXX)")
        pin = f"{digits[:3]}-{digits[3:5]}-{digits[5:]}"
        device_id = device_id.lower()
        async with self._lock:
            if alias in self.sessions:
                raise Conflict(f"a pairing named {alias!r} already exists")
            if any(s.pairing.pairing_data.get("AccessoryPairingID", "").lower() == device_id for s in self.sessions.values()):
                raise Conflict("this accessory is already paired with this gateway")
            assert self.controller is not None
            try:
                discovery = await self.controller.async_find(device_id, timeout=PAIRING_LOOKUP_TIMEOUT)
            except AccessoryNotFoundError as exc:
                raise NotFound(f"accessory {device_id} was not seen on the network within {PAIRING_LOOKUP_TIMEOUT:.0f}s") from exc
            if discovery.paired:
                raise Conflict(
                    "the accessory is already paired to another controller: remove it there "
                    "(or reset its HomeKit pairing) so it accepts a new one"
                )
            try:
                finish = await discovery.async_start_pairing(alias)
                pairing = await finish(pin)
            except AuthenticationError as exc:
                raise BadRequest("wrong setup code") from exc
            except AlreadyPairedError as exc:
                raise Conflict("the accessory is already paired to another controller") from exc
            except (BackoffError, MaxTriesError) as exc:
                raise RateLimited("the accessory refuses new attempts for now; wait, or power-cycle it") from exc
            except (BusyError, UnavailableError, MaxPeersError) as exc:
                raise AccessoryUnavailable(f"{type(exc).__name__}: the accessory cannot pair right now") from exc
            except HomeKitException as exc:
                raise _wrap(exc) from exc
            self.controller.aliases[alias] = pairing
            self.controller.pairings[pairing.id.lower()] = pairing
            self._save()
            return self._add_session(alias, pairing).summary()

    async def unpair(self, alias: str, force: bool = False) -> None:
        async with self._lock:
            session = self.session(alias)
            try:
                await session.pairing.remove_pairing(session.pairing.pairing_data["iOSPairingId"])
            except Exception as exc:  # noqa: BLE001
                if not force:
                    raise UpstreamError(
                        f"could not remove the pairing on the accessory ({exc}); "
                        "retry, or use force=true to forget it locally only"
                    ) from exc
                log.warning("[%s] forced local-only unpair after: %s", alias, exc)
            await session.stop()
            del self.sessions[alias]
            assert self.controller is not None
            self.controller.aliases.pop(alias, None)
            self.controller.pairings.pop(session.pairing.id.lower(), None)
            self._save()

    # -- accessories

    def accessories(self, alias: str | None = None) -> list[dict[str, Any]]:
        sessions = [self.session(alias)] if alias else list(self.sessions.values())
        return [
            {"pairing": s.alias, "available": s.available, **acc}
            for s in sessions
            for acc in s.accessories
        ]

    async def read(self, alias: str, aid: int, iid: int) -> dict[str, Any]:
        return await self.session(alias).read(aid, iid)

    async def write(self, alias: str, aid: int, iid: int, value: Any) -> dict[str, Any]:
        return await self.session(alias).write(aid, iid, value)

    def get_characteristic(self, alias: str, aid: int, iid: int) -> dict[str, Any]:
        return self.session(alias).characteristic(aid, iid)

    # -- events

    def subscribe(self) -> asyncio.Queue:
        queue: asyncio.Queue = asyncio.Queue(maxsize=1000)
        self._subscribers.add(queue)
        return queue

    def unsubscribe(self, queue: asyncio.Queue) -> None:
        self._subscribers.discard(queue)

    def _publish(self, event: dict[str, Any]) -> None:
        for queue in self._subscribers:
            if queue.full():  # a slow consumer loses its oldest event rather than blocking the gateway
                queue.get_nowait()
            queue.put_nowait(event)
