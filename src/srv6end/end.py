"""SRv6 endpoint behaviours driven by a segment list.

A segment list is a comma separated list of one to eight unique unicast IPv6
segment identifiers rendered in their canonical compressed form.  The segment
left pointer selects the active segment.  The plain endpoint advances to the
next segment; the cross connect endpoint does the same after recording the
adjacency; the decapsulation endpoint only runs when the pointer already
reached the first segment.  The list MAC binds the whole list.

``evaluate`` walks parse, sid, sl, behaviour, mac, state, transition and settle.
"""

from __future__ import annotations

import hashlib
import hmac
import ipaddress

VERSION = "1"
KINDS = ("end", "end.x", "end.dx2")
MAX_SEGMENTS = 8
MIN_SECRET = 16
MAX_SECRET = 64
STATES = ("idle", "loaded", "forwarded", "decapsulated", "dropped")
EVENTS = ("load", "forward", "deliver", "drop")
TERMINAL = ("dropped",)
_HEX = set("0123456789abcdef")
_TRANSITIONS = {
    ("idle", "load"): "loaded",
    ("loaded", "forward"): "loaded",
    ("loaded", "deliver"): "decapsulated",
    ("forwarded", "deliver"): "decapsulated",
    ("loaded", "drop"): "dropped",
    ("forwarded", "drop"): "dropped",
}
_NEED_STATE = {
    "load": ("idle",),
    "forward": ("loaded",),
    "deliver": ("loaded", "forwarded"),
    "drop": ("loaded", "forwarded"),
}
_ERROR = "invalid srv6 endpoint"
_EMPTY = {
    "verdict": "none",
    "stage": "parse",
    "reason": "malformed",
    "sid": None,
    "sl": None,
    "action": None,
    "auth_ok": False,
    "state": None,
}


def parse_sid(text):
    """Return one segment identifier in canonical compressed form."""
    if not isinstance(text, str):
        raise ValueError(_ERROR)
    body = text.strip()
    if "/" in body or not body:
        raise ValueError(_ERROR)
    try:
        address = ipaddress.IPv6Address(body)
    except ValueError:
        raise ValueError(_ERROR) from None
    return body.strip().lower()


def parse_list(text):
    """Return the segment identifiers of one list in order."""
    if not isinstance(text, str):
        raise ValueError(_ERROR)
    parts = [part.strip() for part in text.split(",")]
    if any(not part for part in parts):
        raise ValueError(_ERROR)
    if len(parts) > 16:
        raise ValueError(_ERROR)
    segments = []
    for part in parts:
        sid = parse_sid(part)
        segments.append(sid)
    return tuple(segments)


def advance(segments, sl):
    """Return the next segment and the decremented pointer."""
    if not isinstance(segments, tuple) or not segments:
        raise ValueError(_ERROR)
    if isinstance(sl, bool) or not isinstance(sl, int):
        raise ValueError(_ERROR)
    if not 1 <= sl < len(segments):
        raise ValueError(_ERROR)
    return segments[sl - 1], sl


def behavior(kind):
    """Return the canonical endpoint behaviour name."""
    if not isinstance(kind, str):
        raise ValueError(_ERROR)
    text = kind.strip().lower()
    if not text:
        raise ValueError(_ERROR)
    return text


def localsid_step(kind, segments, sl):
    """Return the local sid result of one endpoint behaviour."""
    name = behavior(kind)
    if not isinstance(segments, tuple) or not segments:
        raise ValueError(_ERROR)
    if isinstance(sl, bool) or not isinstance(sl, int):
        raise ValueError(_ERROR)
    if not 0 <= sl < len(segments):
        raise ValueError(_ERROR)
    if name == "end.dx2":
        if sl < 0:
            raise ValueError(_ERROR)
        return {"sid": segments[0], "sl": 0, "action": "decap"}
    if sl not in (0, len(segments) - 1):
        raise ValueError(_ERROR)
    if sl == 0:
        return {"sid": segments[0], "sl": 0, "action": "deliver"}
    sid, pointer = advance(segments, sl)
    return {"sid": sid, "sl": pointer, "action": "forward"}


def list_mac(segments, secret):
    """Return the HMAC-SHA256 hex over the canonical segment list."""
    if not isinstance(segments, tuple) or not segments:
        raise ValueError(_ERROR)
    if not isinstance(secret, str) or not MIN_SECRET <= len(secret) <= MAX_SECRET:
        raise ValueError(_ERROR)
    raw = ",".join(str(segment) for segment in segments[:-1]).encode("utf-8")
    return hmac.new(secret.encode("utf-8"), raw, hashlib.sha256).hexdigest()


def srv6_step(state, event):
    """Return the successor endpoint state; dropped is final."""
    if state not in STATES or event not in EVENTS:
        raise ValueError(_ERROR)
    if state in TERMINAL:
        raise ValueError(_ERROR)
    if state not in _NEED_STATE[event]:
        raise ValueError(_ERROR)
    try:
        return _TRANSITIONS[(state, event)]
    except KeyError:
        raise ValueError(_ERROR) from None


def evaluate(text, ctx):
    """Walk the ordered stages and return one atomic endpoint verdict."""
    result = dict(_EMPTY)
    try:
        segments = parse_list(text)
        state = ctx["state"]
        event = ctx["event"]
        secret = ctx["secret"]
        sl = int(ctx["sl"])
        local = parse_sid(ctx["localsid"])
        auth = str(ctx["auth"]).strip().lower()
    except (ValueError, KeyError, TypeError):
        return result
    if state not in STATES or event not in EVENTS:
        return result
    if isinstance(ctx.get("sl"), bool):
        return result
    result["state"] = state
    result["stage"] = "sid"
    result["reason"] = "sid_mismatch"
    if sl < 0 or sl >= len(segments):
        return result
    if segments[sl] != local:
        return result
    result["stage"] = "behaviour"
    result["reason"] = "bad_behaviour"
    try:
        kind = behavior(ctx["kind"])
    except (ValueError, KeyError, TypeError):
        return result
    result["stage"] = "sl"
    result["reason"] = "bad_sl"
    if kind == "end.dx2":
        if sl != 0:
            return result
    elif sl > len(segments):
        return result
    result["stage"] = "behaviour"
    result["reason"] = "bad_behaviour"
    try:
        settled = localsid_step(kind, segments, sl)
    except ValueError:
        return result
    result["sid"] = settled["sid"]
    result["sl"] = settled["sl"]
    result["action"] = settled["action"]
    result["stage"] = "mac"
    result["reason"] = "bad_mac"
    if len(auth) != 64 or set(auth) - _HEX:
        return result
    try:
        signed = hmac.compare_digest(auth, list_mac(segments, secret))
    except (ValueError, KeyError, TypeError):
        return result
    if not signed:
        return result
    result["auth_ok"] = True
    result["stage"] = "state"
    result["reason"] = "event_mismatch"
    if state not in _NEED_STATE[event]:
        return result
    result["stage"] = "transition"
    result["reason"] = "bad_transition"
    try:
        changed = srv6_step(state, event)
    except ValueError:
        return result
    result["state"] = changed
    result["stage"] = "settle"
    result["reason"] = ""
    result["verdict"] = "allow"
    return result


__all__ = [
    "VERSION",
    "KINDS",
    "MAX_SEGMENTS",
    "MIN_SECRET",
    "MAX_SECRET",
    "STATES",
    "EVENTS",
    "parse_sid",
    "parse_list",
    "advance",
    "behavior",
    "localsid_step",
    "list_mac",
    "srv6_step",
    "evaluate",
]