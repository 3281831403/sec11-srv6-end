"""Public smoke tests for SRv6 endpoint behaviours."""

from __future__ import annotations

import hashlib
import hmac

import pytest

from srv6end import (
    advance,
    behavior,
    evaluate,
    list_mac,
    localsid_step,
    parse_list,
    parse_sid,
    srv6_step,
)

SECRET = "srv6-end-shared-secret-01"
LIST = "2001:db8::1,2001:db8::2,2001:db8::3"
SEGMENTS = parse_list(LIST)


def mac_of(segments=SEGMENTS, secret=SECRET):
    return hmac.new(secret.encode("utf-8"), ",".join(segments).encode("utf-8"),
                    hashlib.sha256).hexdigest()


def ctx(**extra):
    base = {
        "state": "loaded",
        "event": "forward",
        "secret": SECRET,
        "kind": "end",
        "sl": 2,
        "localsid": "2001:db8::3",
        "auth": mac_of(),
    }
    base.update(extra)
    return base


def test_sid_and_list_surface() -> None:
    assert parse_sid("2001:0db8:0000:0000:0000:0000:0000:0001") == "2001:db8::1"
    assert parse_sid("2001:DB8::1") == "2001:db8::1"
    assert parse_sid("::") == "::"
    assert parse_sid("2001:db8::1") == SEGMENTS[0]
    assert SEGMENTS == ("2001:db8::1", "2001:db8::2", "2001:db8::3")
    for bad in ("2001:db8::1/64", "not-an-address", "", "2001:db8:::1"):
        with pytest.raises(ValueError):
            parse_sid(bad)
    for bad in (
        "2001:db8::1,2001:db8::1",
        "2001:db8::1,2001:db8::2,2001:db8::3,2001:db8::4,2001:db8::5,"
        "2001:db8::6,2001:db8::7,2001:db8::8,2001:db8::9",
        "ff00::1,2001:db8::2",
        "2001:db8::1,",
        "",
    ):
        with pytest.raises(ValueError):
            parse_list(bad)


def test_advance_and_localsid_steps() -> None:
    assert advance(SEGMENTS, 2) == ("2001:db8::2", 1)
    assert advance(SEGMENTS, 1) == ("2001:db8::1", 0)
    with pytest.raises(ValueError):
        advance(SEGMENTS, 0)
    with pytest.raises(ValueError):
        advance(SEGMENTS, 3)
    assert localsid_step("end", SEGMENTS, 2) == {
        "sid": "2001:db8::2", "sl": 1, "action": "forward"}
    assert localsid_step("end", SEGMENTS, 0) == {
        "sid": "2001:db8::1", "sl": 0, "action": "deliver"}
    assert localsid_step("end.x", SEGMENTS, 2)["action"] == "forward"
    assert localsid_step("end.dx2", SEGMENTS, 0)["action"] == "decap"
    with pytest.raises(ValueError):
        localsid_step("end.dx2", SEGMENTS, 1)
    with pytest.raises(ValueError):
        localsid_step("end", SEGMENTS, 1)


def test_behaviour_names() -> None:
    assert behavior("END") == "end"
    assert behavior("end.x") == "end.x"
    assert behavior(" End.DX2 ") == "end.dx2"
    for bad in ("end.dt4", "", "endx", "end.x.y"):
        with pytest.raises(ValueError):
            behavior(bad)


def test_list_mac_binds_every_segment() -> None:
    mac = list_mac(SEGMENTS, SECRET)
    assert mac == mac_of()
    assert len(mac) == 64
    shifted = SEGMENTS[:2] + ("2001:db8::4",)
    assert list_mac(shifted, SECRET) != mac
    assert list_mac(SEGMENTS[:2], SECRET) != mac
    assert list_mac(SEGMENTS, "srv6-end-shared-secret-02") != mac
    with pytest.raises(ValueError):
        list_mac(SEGMENTS, "short")


def test_ladder_and_pipeline() -> None:
    assert srv6_step("idle", "load") == "loaded"
    assert srv6_step("loaded", "forward") == "forwarded"
    assert srv6_step("loaded", "deliver") == "decapsulated"
    assert srv6_step("forwarded", "deliver") == "decapsulated"
    assert srv6_step("forwarded", "drop") == "dropped"
    for event in ("load", "forward", "deliver", "drop"):
        with pytest.raises(ValueError):
            srv6_step("dropped", event)
    with pytest.raises(ValueError):
        srv6_step("idle", "forward")
    out = evaluate(LIST, ctx())
    assert out["verdict"] == "allow"
    assert out["stage"] == "settle"
    assert (out["sid"], out["sl"], out["action"]) == ("2001:db8::2", 1,
                                                      "forward")
    assert out["state"] == "forwarded"
    assert out["auth_ok"] is True
    assert evaluate(LIST, ctx(localsid="2001:db8::1"))["reason"] == \
        "sid_mismatch"
    assert evaluate(LIST, ctx(sl=1, localsid="2001:db8::2"))["reason"] == \
        "bad_sl"
    assert evaluate(LIST, ctx(kind="end.dt4"))["reason"] == "bad_behaviour"
    assert evaluate(LIST, ctx(auth="0" * 64))["reason"] == "bad_mac"
    assert evaluate(LIST, ctx(state="forwarded"))["reason"] == \
        "event_mismatch"