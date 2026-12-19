import pytest

from hap_gateway.model import InvalidValue, coerce_value, index_characteristics, normalize_accessories

from conftest import raw_accessories


def test_normalize_names_types_and_info():
    acc = normalize_accessories(raw_accessories())[0]
    assert acc["name"] == "My Thermostat" and acc["manufacturer"] == "ecobee Inc."
    thermostat = next(s for s in acc["services"] if s["type"] == "thermostat")
    assert thermostat["primary"] is True
    target = next(c for c in thermostat["characteristics"] if c["iid"] == 20)
    assert target["type"] == "temperature_target"
    assert target["writable"] and target["notifies"] and target["readable"]
    assert (target["min"], target["max"], target["step"]) == (7.2, 33.3, 0.1)


def test_known_vendor_characteristics_get_a_name_and_keep_their_uuid():
    acc = normalize_accessories(raw_accessories())[0]
    vendor = next(c for s in acc["services"] for c in s["characteristics"] if c["iid"] == 41)
    assert vendor["type"] == "vendor_ecobee_timestamp"
    assert vendor["type_uuid"] == "1621F556-1367-443C-AF19-82AF018E99DE"


def test_unknown_characteristics_use_their_uuid_as_type():
    raw = raw_accessories()
    unknown = "12345678-1234-1234-1234-123456789abc"
    raw[0]["services"][1]["characteristics"][3]["type"] = unknown
    acc = normalize_accessories(raw)[0]
    vendor = next(c for s in acc["services"] for c in s["characteristics"] if c["iid"] == 41)
    assert vendor["type"] == vendor["type_uuid"] == unknown.upper()


def test_index_shares_objects_with_tree():
    accs = normalize_accessories(raw_accessories())
    idx = index_characteristics(accs)
    idx[(1, 20)]["value"] = 99
    assert accs[0]["services"][1]["characteristics"][1]["value"] == 99


def char(**kw):
    return {"format": "float", "min": 7.2, "max": 33.3, **kw}


@pytest.mark.parametrize("value,expected", [(22, 22.0), (22.5, 22.5)])
def test_float_ok(value, expected):
    assert coerce_value(char(), value) == expected


@pytest.mark.parametrize("value", [5, 40, "22", True, None])
def test_float_rejected(value):
    with pytest.raises(InvalidValue):
        coerce_value(char(), value)


def test_enum_uses_valid_values():
    c = {"format": "uint8", "min": 0, "max": 3, "valid_values": [0, 1, 3]}
    assert coerce_value(c, 3) == 3
    with pytest.raises(InvalidValue):
        coerce_value(c, 2)
    with pytest.raises(InvalidValue):
        coerce_value(c, 1.5)


def test_bool_accepts_bool_and_01_only():
    assert coerce_value({"format": "bool"}, True) is True
    assert coerce_value({"format": "bool"}, 0) is False
    with pytest.raises(InvalidValue):
        coerce_value({"format": "bool"}, 2)
