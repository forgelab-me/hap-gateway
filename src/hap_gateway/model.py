"""Turn aiohomekit's raw accessory database into the gateway's JSON model.

HAP identifies services and characteristics by UUID. We keep the UUID (``type_uuid``) and add a
readable ``type`` for the ones the HAP specification defines (``temperature_current``,
``thermostat``...); vendor-specific ones keep their UUID as ``type`` so nothing is hidden.
"""
from __future__ import annotations

from typing import Any

from aiohomekit.model.characteristics import CharacteristicsTypes
from aiohomekit.model.services import ServicesTypes

_INFO_SERVICE = "0000003E-0000-1000-8000-0026BB765291"
_INFO_FIELDS = {
    "00000023-0000-1000-8000-0026BB765291": "name",
    "00000020-0000-1000-8000-0026BB765291": "manufacturer",
    "00000021-0000-1000-8000-0026BB765291": "model",
    "00000030-0000-1000-8000-0026BB765291": "serial_number",
    "00000052-0000-1000-8000-0026BB765291": "firmware_revision",
}


def _names(cls: type) -> dict[str, str]:
    return {v: k.lower() for k, v in vars(cls).items() if k.isupper() and isinstance(v, str) and "-" in v}


CHARACTERISTIC_NAMES = _names(CharacteristicsTypes)
SERVICE_NAMES = _names(ServicesTypes)


def characteristic_name(uuid: str) -> str:
    return CHARACTERISTIC_NAMES.get(uuid.upper(), uuid.upper())


def service_name(uuid: str) -> str:
    return SERVICE_NAMES.get(uuid.upper(), uuid.upper())


def normalize_accessories(raw: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Convert ``list_accessories_and_characteristics()`` output to the gateway model."""
    accessories = []
    for acc in raw:
        info: dict[str, Any] = {}
        services = []
        for svc in acc.get("services", []):
            chars = []
            for ch in svc.get("characteristics", []):
                perms = list(ch.get("perms", []))
                if svc["type"].upper() == _INFO_SERVICE and ch["type"].upper() in _INFO_FIELDS:
                    info[_INFO_FIELDS[ch["type"].upper()]] = ch.get("value")
                item: dict[str, Any] = {
                    "iid": ch["iid"],
                    "type": characteristic_name(ch["type"]),
                    "type_uuid": ch["type"].upper(),
                    "value": ch.get("value"),
                    "format": ch.get("format"),
                    "unit": ch.get("unit"),
                    "perms": perms,
                    "readable": "pr" in perms,
                    "writable": "pw" in perms,
                    "notifies": "ev" in perms,
                }
                for src, dst in (("minValue", "min"), ("maxValue", "max"), ("minStep", "step")):
                    if src in ch:
                        item[dst] = ch[src]
                if "valid-values" in ch:
                    item["valid_values"] = ch["valid-values"]
                chars.append(item)
            services.append(
                {
                    "iid": svc["iid"],
                    "type": service_name(svc["type"]),
                    "type_uuid": svc["type"].upper(),
                    "primary": bool(svc.get("primary", False)),
                    "characteristics": chars,
                }
            )
        accessories.append({"aid": acc["aid"], **info, "services": services})
    return accessories


def index_characteristics(accessories: list[dict[str, Any]]) -> dict[tuple[int, int], dict[str, Any]]:
    """Map ``(aid, iid)`` to the characteristic dict (the same objects, so updates show in the tree)."""
    return {
        (acc["aid"], ch["iid"]): ch
        for acc in accessories
        for svc in acc["services"]
        for ch in svc["characteristics"]
    }


class InvalidValue(ValueError):
    """A value that cannot be written to a characteristic (wrong type, out of range, not allowed)."""


_INT_FORMATS = {"uint8", "uint16", "uint32", "uint64", "int"}


def coerce_value(char: dict[str, Any], value: Any) -> Any:
    """Validate ``value`` against the characteristic's declared format and limits."""
    fmt = char.get("format")
    if fmt == "bool":
        if isinstance(value, bool):
            return value
        if value in (0, 1):
            return bool(value)
        raise InvalidValue("expected a boolean")
    if fmt in _INT_FORMATS or fmt == "float":
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            raise InvalidValue(f"expected a number for format {fmt}")
        if fmt in _INT_FORMATS:
            if float(value) != int(value):
                raise InvalidValue(f"expected an integer for format {fmt}")
            value = int(value)
        else:
            value = float(value)
        if "min" in char and value < char["min"]:
            raise InvalidValue(f"value below minimum {char['min']}")
        if "max" in char and value > char["max"]:
            raise InvalidValue(f"value above maximum {char['max']}")
        valid = char.get("valid_values")
        if valid is not None and value not in valid:
            raise InvalidValue(f"value not in valid values {valid}")
        return value
    if fmt == "string":
        if not isinstance(value, str):
            raise InvalidValue("expected a string")
        return value
    # tlv8 / data: opaque, passed through as the base64 string the accessory expects.
    if not isinstance(value, str):
        raise InvalidValue(f"expected a base64 string for format {fmt}")
    return value
