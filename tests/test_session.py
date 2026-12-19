import pytest

from hap_gateway.gateway import Forbidden, InvalidInput, NotFound, UpstreamError


async def test_refresh_loads_tree_and_subscribes_to_notifiable(session, pairing):
    assert session.available and session.last_error is None
    assert session.summary()["name"] == "My Thermostat"
    assert sorted(pairing.subscribed) == [(1, 18), (1, 19), (1, 20)]


async def test_pushed_event_updates_value_and_emits_once(session, pairing):
    pairing.push({(1, 20): {"value": 23.0}})
    pairing.push({(1, 20): {"value": 23.0}})  # same value again: no duplicate event
    assert session.characteristic(1, 20)["value"] == 23.0
    assert [e["value"] for e in session.events] == [23.0]
    assert session.events[0]["type"] == "temperature_target" and session.events[0]["pairing"] == "ecobee"


async def test_empty_event_requests_a_refresh_and_unknown_keys_are_ignored(session, pairing):
    pairing.push({})
    assert session._wake.is_set()
    pairing.push({(9, 9): {"value": 1}})
    assert session.events == []


async def test_write_validates_then_sends_then_updates_cache(session, pairing):
    ch = await session.write(1, 20, 22.5)
    assert pairing.writes == [[(1, 20, 22.5)]]
    assert ch["value"] == 22.5


async def test_write_rejects_bad_values_without_calling_the_accessory(session, pairing):
    with pytest.raises(InvalidInput):
        await session.write(1, 20, 99)
    assert pairing.writes == []


async def test_write_to_read_only_characteristic_is_forbidden(session):
    with pytest.raises(Forbidden):
        await session.write(1, 19, 20.0)


async def test_unknown_characteristic_is_not_found(session):
    with pytest.raises(NotFound):
        await session.write(1, 999, 1)


async def test_accessory_refusal_is_reported_and_cache_not_updated(session, pairing):
    pairing.reject_writes = True
    with pytest.raises(UpstreamError):
        await session.write(1, 20, 22.5)
    assert session.characteristic(1, 20)["value"] == 22.0


async def test_live_read_refreshes_cache(session, pairing):
    pairing.live_value = 21.7
    ch = await session.read(1, 19)
    assert ch["value"] == 21.7 and session.events[-1]["value"] == 21.7
