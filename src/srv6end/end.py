"""SRv6 endpoint behaviours driven by a segment list.

A segment list is a comma separated list of one to eight unique unicast IPv6
segment identifiers rendered in their canonical compressed form.  The segment
left pointer selects the active segment.  The plain endpoint (``end``) and the
cross connect endpoint (``end.x``) advance only when the pointer sits on the
last segment: the preceding segment becomes the next hop and the pointer is
decremented; when the pointer is zero the packet is delivered directly.  The
decapsulation endpoint (``end.dx2``) only runs when the pointer has already
reached the first segment.  The list MAC binds the whole canonical list with
HMAC-SHA256.

``evaluate`` walks the ordered acceptance stages parse, local-sid,
behaviour, pointer, mac, state and settle, stopping at the first failure and
returning only the fields confirmed by the stages already passed.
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
    ("loaded", "forward"): "forwarded",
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
    """Return one segment identifier in canonical compressed form.

    Anything that is not a syntactically valid unicast IPv6 address without a
    prefix length (including multicast addresses and empty strings) raises
    ``ValueError``.  Long zero runs and the ``::`` shorthand are normalised to
    the canonical lower-case compressed representation.
    """
    if not isinstance(text, str):
        raise ValueError(_ERROR)
    body = text.strip()
    if not body or "/" in body:
        raise ValueError(_ERROR)
    try:
        address = ipaddress.IPv6Address(body)
    except ValueError:
        raise ValueError(_ERROR) from None
    if address.is_multicast:
        raise ValueError(_ERROR)
    return address.compressed


def parse_list(text):
    """Return the canonical segment identifiers of one list in order.

    The list holds one to eight segments.  Empty segments (trailing, leading
    or doubled commas), prefix lengths, multicast addresses and duplicate
    segments (compared after canonical normalisation) are all rejected.
    """
    if not isinstance(text, str):
        raise ValueError(_ERROR)
    parts = [part.strip() for part in text.split(",")]
    if any(not part for part in parts):
        raise ValueError(_ERROR)
    if not 1 <= len(parts) <= MAX_SEGMENTS:
        raise ValueError(_ERROR)
    segments = tuple(parse_sid(part) for part in parts)
    if len(set(segments)) != len(segments):
        raise ValueError(_ERROR)
    return segments


def advance(segments, sl):
    """Return the next-hop segment and the decremented pointer.

    The pointer must point at a position that has a preceding segment
    (``1 <= sl < len(segments)``).  The next hop is the segment immediately
    before the active one and the new pointer is ``sl - 1``; a pointer of
    zero means direct delivery and never advances.
    """
    if not isinstance(segments, tuple) or not segments:
        raise ValueError(_ERROR)
    if isinstance(sl, bool) or not isinstance(sl, int):
        raise ValueError(_ERROR)
    if not 1 <= sl < len(segments):
        raise ValueError(_ERROR)
    return segments[sl - 1], sl - 1


def behavior(kind):
    """Return the canonical lower-case endpoint behaviour name.

    Only the three recognised behaviours ``end`` (last endpoint), ``end.x``
    (last endpoint cross-connect) and ``end.dx2`` (last endpoint
    decapsulation) are accepted; matching is case-insensitive after trimming.
    """
    if not isinstance(kind, str):
        raise ValueError(_ERROR)
    text = kind.strip().lower()
    if text not in KINDS:
        raise ValueError(_ERROR)
    return text


def localsid_step(kind, segments, sl):
    """Return the local sid result of one endpoint behaviour at pointer ``sl``."""
    name = behavior(kind)
    if not isinstance(segments, tuple) or not segments:
        raise ValueError(_ERROR)
    if isinstance(sl, bool) or not isinstance(sl, int):
        raise ValueError(_ERROR)
    if not 0 <= sl < len(segments):
        raise ValueError(_ERROR)
    if name == "end.dx2":
        # Decapsulation is only legal once the pointer reached the first
        # segment; any earlier pointer position is void.
        if sl != 0:
            raise ValueError(_ERROR)
        return {"sid": segments[0], "sl": 0, "action": "decap"}
    # Plain and cross-connect endpoints act only at the first position
    # (direct delivery) or at the last position (one forward hop).
    if sl not in (0, len(segments) - 1):
        raise ValueError(_ERROR)
    if sl == 0:
        return {"sid": segments[0], "sl": 0, "action": "deliver"}
    sid, pointer = advance(segments, sl)
    return {"sid": sid, "sl": pointer, "action": "forward"}


def list_mac(segments, secret):
    """Return the lower-case hex HMAC-SHA256 over the whole canonical list.

    The authenticated bytes are the canonical segment strings joined by
    commas, so changing any segment -- in particular the last one -- changes
    the digest.
    """
    if not isinstance(segments, tuple) or not segments:
        raise ValueError(_ERROR)
    if not isinstance(secret, str) or not MIN_SECRET <= len(secret) <= MAX_SECRET:
        raise ValueError(_ERROR)
    raw = ",".join(segments).encode("utf-8")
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
    """Walk the ordered stages and return one atomic endpoint verdict.

    Stage order is parse, local-sid, behaviour, pointer, mac, state and
    settle.  The first failed stage stops acceptance; the returned mapping
    keeps the fixed verdict shape and only the fields confirmed by stages
    that passed.  The function is pure: repeating the same request yields
    field-by-field identical results.
    """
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

    # Stage 1 - 本地点: the receiver accepts only when its local sid equals
    # the segment selected by the (in-range) left pointer.
    result["state"] = state
    result["stage"] = "sid"
    result["reason"] = "sid_mismatch"
    if sl < 0 or sl >= len(segments) or segments[sl] != local:
        return result

    # Stage 2 - 行为: exactly one of the three recognised behaviour names.
    result["stage"] = "behaviour"
    result["reason"] = "bad_behaviour"
    try:
        kind = behavior(ctx["kind"])
    except (ValueError, KeyError, TypeError):
        return result

    # Stage 3 - 指针: behaviour-specific pointer position and next-hop
    # decision.  A failure here leaves sid/sl/action unconfirmed.
    result["stage"] = "sl"
    result["reason"] = "bad_sl"
    try:
        settled = localsid_step(kind, segments, sl)
    except ValueError:
        return result
    result["sid"] = settled["sid"]
    result["sl"] = settled["sl"]
    result["action"] = settled["action"]

    # Stage 4 - 校验: full 64-character hex HMAC-SHA256 comparison; a prefix
    # or truncated digest must never be accepted.
    result["stage"] = "mac"
    result["reason"] = "bad_mac"
    if len(auth) != 64 or any(char not in _HEX for char in auth):
        return result
    try:
        expected = list_mac(segments, secret)
    except (ValueError, KeyError, TypeError):
        return result
    if not hmac.compare_digest(auth, expected):
        return result
    result["auth_ok"] = True

    # Stage 5 - 状态: the state machine must admit the event.
    result["stage"] = "state"
    result["reason"] = "event_mismatch"
    if state not in _NEED_STATE[event]:
        return result
    try:
        changed = srv6_step(state, event)
    except ValueError:
        result["stage"] = "transition"
        result["reason"] = "bad_transition"
        return result
    result["state"] = changed

    # Stage 6 - 落定: accept and commit the successor state.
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
