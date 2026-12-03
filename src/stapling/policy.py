"""OCSP stapling policy: timestamps, response freshness, responder delegation
and the five stage staple decision.

A check walks ``received -> parsed -> fresh -> delegated -> decided``.
"""

from __future__ import annotations

import copy
from datetime import datetime, timezone

STAGES = ("received", "parsed", "fresh", "delegated", "decided")
STATUSES = ("good", "revoked", "unknown")
MODES = ("enforce", "report")
RESPONSE_KEYS = {
    "status",
    "this_update",
    "next_update",
    "produced_at",
    "serial",
    "issuer",
    "responder",
    "revoked_at",
}
RESPONDER_KEYS = {"name", "issuer", "eku", "delegated"}
POLICY_KEYS = {"mode", "require_staple", "max_age", "trust_delegated", "allow_unknown", "archive_cutoff"}
CONTEXT_KEYS = {"now", "staple_present", "serial"}
FLAGS = ("require_staple", "trust_delegated", "allow_unknown")

_HEX = set("0123456789abcdef")


def parse_timestamp(text):
    """Parse one utc timestamp with a trailing Z."""
    if not isinstance(text, str) or len(text) != 20:
        raise ValueError("timestamps are YYYY-MM-DDTHH:MM:SSZ")
    for index, expected in ((4, "-"), (7, "-"), (10, "T"), (13, ":"), (16, ":"), (19, "Z")):
        if text[index] != expected:
            raise ValueError("timestamps are YYYY-MM-DDTHH:MM:SSZ")
    try:
        moment = datetime.strptime(text, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except ValueError:
        raise ValueError("timestamps name a real utc instant") from None
    return int(moment.timestamp())


def parse_policy(doc):
    """Validate one stapling policy."""
    if not isinstance(doc, dict) or set(doc) != POLICY_KEYS:
        raise ValueError("a policy carries the six expected fields")
    mode = doc["mode"]
    if mode not in MODES:
        raise ValueError("unknown policy mode")
    out = {"mode": mode}
    for key in FLAGS:
        if not isinstance(doc[key], bool):
            raise ValueError("%s is a boolean" % key)
        out[key] = doc[key]
    age = doc["max_age"]
    if not isinstance(age, int) or isinstance(age, bool) or not 0 <= age <= 86400:
        raise ValueError("max_age runs from zero to one day in seconds")
    out["max_age"] = age
    cutoff = doc["archive_cutoff"]
    if cutoff is not None:
        parse_timestamp(cutoff)
    out["archive_cutoff"] = cutoff
    return out


def parse_response(doc):
    """Validate one stapled response, accepting an absent staple."""
    if doc is None:
        return None
    if not isinstance(doc, dict) or set(doc) != RESPONSE_KEYS:
        raise ValueError("a response carries the eight expected fields")
    status = doc["status"]
    if status not in STATUSES:
        raise ValueError("unknown response status")
    for key in ("this_update", "next_update", "produced_at"):
        parse_timestamp(doc[key])
    serial = doc["serial"]
    if not isinstance(serial, str) or not 1 <= len(serial) <= 40:
        raise ValueError("serials hold one to forty hex digits")
    if any(char not in _HEX for char in serial):
        raise ValueError("serials are lowercase hex")
    issuer = doc["issuer"]
    if not isinstance(issuer, str) or not issuer:
        raise ValueError("the response names its issuer")
    responder = doc["responder"]
    if not isinstance(responder, dict) or set(responder) != RESPONDER_KEYS:
        raise ValueError("a responder carries name, issuer, eku and delegated")
    for key in ("name", "issuer"):
        if not isinstance(responder[key], str) or not responder[key]:
            raise ValueError("responder names are non empty strings")
    if not isinstance(responder["delegated"], bool):
        raise ValueError("delegated is a boolean")
    eku = responder["eku"]
    if not isinstance(eku, (list, tuple)) or len(eku) > 8:
        raise ValueError("eku is a list of at most eight entries")
    for entry in eku:
        if not isinstance(entry, str) or not entry:
            raise ValueError("eku entries are non empty strings")
    revoked_at = doc["revoked_at"]
    if revoked_at is not None:
        parse_timestamp(revoked_at)
    if status == "revoked" and revoked_at is None:
        raise ValueError("a revoked response carries the revocation time")
    return {
        "status": status,
        "this_update": doc["this_update"],
        "next_update": doc["next_update"],
        "produced_at": doc["produced_at"],
        "serial": serial,
        "issuer": issuer,
        "responder": {
            "name": responder["name"],
            "issuer": responder["issuer"],
            "eku": list(eku),
            "delegated": responder["delegated"],
        },
        "revoked_at": revoked_at,
    }


def check_freshness(response, now, max_age):
    """Require the response to sit inside its window and the age limit."""
    if not isinstance(max_age, int) or isinstance(max_age, bool) or not 0 <= max_age <= 86400:
        raise ValueError("max_age runs from zero to one day in seconds")
    if not isinstance(response, dict):
        raise ValueError("freshness needs a response")
    moment = parse_timestamp(now)
    this_update = parse_timestamp(response["this_update"])
    next_update = parse_timestamp(response["next_update"])
    produced_at = parse_timestamp(response["produced_at"])
    if next_update <= this_update:
        raise ValueError("the response window is ordered")
    if moment < this_update:
        raise ValueError("the response is not valid yet")
    if moment >= next_update:
        raise ValueError("the response has expired")
    if moment - produced_at > max_age:
        raise ValueError("the response is older than the policy allows")
    return True


def check_delegation(response, policy, issuer):
    """Require the responder to be trusted by the issuing ca."""
    if not isinstance(issuer, str) or not issuer:
        raise ValueError("the expected issuer is a non empty string")
    if not isinstance(response, dict) or not isinstance(policy, dict):
        raise ValueError("delegation needs a response and a policy")
    if response["issuer"] != issuer:
        raise ValueError("the response names another issuer")
    responder = response["responder"]
    if not responder["delegated"]:
        return True
    if not policy["trust_delegated"]:
        raise ValueError("this policy does not trust delegated responders")
    if responder["issuer"] != issuer:
        raise ValueError("the responder is not delegated by this issuer")
    if "OCSPSigning" not in responder["eku"]:
        raise ValueError("the responder lacks the signing key usage")
    return True


def _verdict(policy, action, reason, status):
    """Shape one decision, softening rejections in report mode."""
    if action == "reject" and policy["mode"] == "report":
        return {"action": "report", "reason": reason, "status": status}
    return {"action": action, "reason": reason, "status": status}


def decide(response, policy, context):
    """Combine the staple facts into one accept reject or report verdict."""
    if not isinstance(policy, dict) or set(policy) != POLICY_KEYS:
        raise ValueError("a policy carries the six expected fields")
    if not isinstance(context, dict) or set(context) != CONTEXT_KEYS:
        raise ValueError("a context carries now, staple_present and serial")
    if not isinstance(context["staple_present"], bool):
        raise ValueError("staple_present is a boolean")
    if not context["staple_present"]:
        if policy["require_staple"]:
            return _verdict(policy, "reject", "missing staple", "absent")
        return _verdict(policy, "accept", "no staple", "absent")
    if response is None:
        return _verdict(policy, "reject", "missing staple", "absent")
    status = response["status"]
    if context["serial"] != response["serial"]:
        return _verdict(policy, "reject", "serial mismatch", status)
    if status == "revoked":
        return _verdict(policy, "reject", "revoked", status)
    if status == "unknown":
        if policy["allow_unknown"]:
            return _verdict(policy, "accept", "unknown accepted", status)
        return _verdict(policy, "reject", "unknown status", status)
    return _verdict(policy, "accept", "good", status)


def open_check(spec):
    """Open a staple check in the received stage, copying the spec."""
    if not isinstance(spec, dict) or set(spec) != {"response", "policy", "context"}:
        raise ValueError("a spec holds a response, a policy and a context")
    return {
        "stage": "received",
        "spec": copy.deepcopy(spec),
        "policy": None,
        "response": None,
        "result": None,
    }


def advance_check(session, stage):
    """Move a staple check exactly one stage forward and return the new state."""
    if not isinstance(session, dict) or session.get("stage") not in STAGES:
        raise ValueError("session must be a live check")
    if not isinstance(stage, str) or stage not in STAGES:
        raise ValueError("unknown stage")
    current = STAGES.index(session["stage"])
    target = STAGES.index(stage)
    if target != current + 1:
        raise ValueError("check stages advance one step at a time")
    state = copy.deepcopy(session)
    if stage == "parsed":
        state["policy"] = parse_policy(state["spec"]["policy"])
        state["response"] = parse_response(state["spec"]["response"])
    elif stage == "fresh":
        if state["response"] is not None:
            check_freshness(state["response"], state["spec"]["context"]["now"], state["policy"]["max_age"])
    elif stage == "delegated":
        if state["response"] is not None:
            check_delegation(state["response"], state["policy"], state["response"]["issuer"])
    else:
        verdict = decide(state["response"], state["policy"], state["spec"]["context"])
        state["result"] = {
            "action": verdict["action"],
            "reason": verdict["reason"],
            "status": verdict["status"],
            "serial": None if state["response"] is None else state["response"]["serial"],
        }
    state["stage"] = stage
    return state


def check_staple(spec):
    """Run the whole staple pipeline and return its result."""
    session = open_check(spec)
    for stage in STAGES[1:]:
        session = advance_check(session, stage)
    return dict(session["result"])