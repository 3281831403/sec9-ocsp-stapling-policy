"""Public contract tests for the ocsp stapling policy engine."""

from __future__ import annotations

import pytest

from stapling import (
    advance_check,
    check_delegation,
    check_freshness,
    check_staple,
    decide,
    open_check,
    parse_policy,
    parse_response,
    parse_timestamp,
)

RESPONSE = {
    "status": "good",
    "this_update": "2026-01-01T00:00:00Z",
    "next_update": "2026-01-08T00:00:00Z",
    "produced_at": "2026-01-01T00:00:00Z",
    "serial": "0a1b2c",
    "issuer": "Example Root CA",
    "responder": {"name": "ocsp.example.com", "issuer": "Example Root CA", "eku": ["OCSPSigning"], "delegated": True},
    "revoked_at": None,
}
POLICY = {
    "mode": "enforce",
    "require_staple": True,
    "max_age": 3600,
    "trust_delegated": True,
    "allow_unknown": False,
    "archive_cutoff": None,
}
CONTEXT = {"now": "2026-01-01T00:30:00Z", "staple_present": True, "serial": "0a1b2c"}


def test_timestamps_and_shape() -> None:
    assert parse_timestamp("2026-01-01T00:00:00Z") == 1767225600
    assert parse_timestamp("2026-01-02T03:04:05Z") - parse_timestamp("2026-01-01T00:00:00Z") == 97445
    with pytest.raises(ValueError):
        parse_timestamp("2026-01-01T00:00:00+00:00")
    with pytest.raises(ValueError):
        parse_timestamp("2026-01-01T00:00:00z")
    with pytest.raises(ValueError):
        parse_timestamp("2026-02-30T00:00:00Z")
    with pytest.raises(ValueError):
        parse_timestamp("2026-01-01 00:00:00Z")
    assert parse_response(None) is None
    assert parse_policy(POLICY)["max_age"] == 3600
    with pytest.raises(ValueError):
        parse_response(dict(RESPONSE, status="revoked", revoked_at=None))
    with pytest.raises(ValueError):
        parse_response(dict(RESPONSE, serial="0A1B2C"))
    with pytest.raises(ValueError):
        parse_response(dict(RESPONSE, status="stale"))


def test_freshness_window() -> None:
    assert check_freshness(RESPONSE, CONTEXT["now"], 3600) is True
    assert check_freshness(RESPONSE, CONTEXT["now"], 1800) is True
    with pytest.raises(ValueError):
        check_freshness(RESPONSE, CONTEXT["now"], 1799)
    tight = dict(RESPONSE, next_update="2026-01-01T01:00:00Z")
    with pytest.raises(ValueError):
        check_freshness(tight, "2026-01-01T01:00:00Z", 3600)
    with pytest.raises(ValueError):
        check_freshness(RESPONSE, "2025-12-31T23:59:59Z", 86400)
    with pytest.raises(ValueError):
        check_freshness(dict(RESPONSE, next_update="2026-01-01T00:00:00Z"), CONTEXT["now"], 3600)


def test_responder_delegation() -> None:
    assert check_delegation(RESPONSE, POLICY, "Example Root CA") is True
    bad_issuer = dict(RESPONSE, responder=dict(RESPONSE["responder"], issuer="Other CA"))
    with pytest.raises(ValueError):
        check_delegation(bad_issuer, POLICY, "Example Root CA")
    no_eku = dict(RESPONSE, responder=dict(RESPONSE["responder"], eku=["serverAuth"]))
    with pytest.raises(ValueError):
        check_delegation(no_eku, POLICY, "Example Root CA")
    with pytest.raises(ValueError):
        check_delegation(RESPONSE, dict(POLICY, trust_delegated=False), "Example Root CA")
    direct = dict(RESPONSE, responder=dict(RESPONSE["responder"], delegated=False, eku=[]))
    assert check_delegation(direct, dict(POLICY, trust_delegated=False), "Example Root CA") is True
    with pytest.raises(ValueError):
        check_delegation(RESPONSE, POLICY, "Other Root CA")


def test_staple_decisions() -> None:
    assert decide(RESPONSE, POLICY, CONTEXT) == {"action": "accept", "reason": "good", "status": "good"}
    revoked = dict(RESPONSE, status="revoked", revoked_at="2025-12-31T00:00:00Z")
    assert decide(revoked, POLICY, CONTEXT) == {"action": "reject", "reason": "revoked", "status": "revoked"}
    assert decide(RESPONSE, POLICY, dict(CONTEXT, serial="ffff"))["reason"] == "serial mismatch"
    absent = dict(CONTEXT, staple_present=False)
    assert decide(RESPONSE, POLICY, absent) == {"action": "reject", "reason": "missing staple", "status": "absent"}
    assert decide(RESPONSE, dict(POLICY, mode="report"), absent)["action"] == "report"
    unknown = dict(RESPONSE, status="unknown")
    assert decide(unknown, POLICY, CONTEXT)["reason"] == "unknown status"
    assert decide(unknown, dict(POLICY, allow_unknown=True), CONTEXT)["action"] == "accept"


def test_check_pipeline() -> None:
    spec = {"response": RESPONSE, "policy": POLICY, "context": CONTEXT}
    session = open_check(spec)
    assert session["stage"] == "received"
    with pytest.raises(ValueError):
        advance_check(session, "fresh")
    parsed = advance_check(session, "parsed")
    assert parsed["stage"] == "parsed"
    assert session["policy"] is None
    with pytest.raises(ValueError):
        advance_check(parsed, "parsed")
    with pytest.raises(ValueError):
        advance_check(parsed, "delegated")
    fresh = advance_check(parsed, "fresh")
    delegated = advance_check(fresh, "delegated")
    decided = advance_check(delegated, "decided")
    expected = {"action": "accept", "reason": "good", "status": "good", "serial": "0a1b2c"}
    assert decided["result"] == expected
    assert check_staple(spec) == expected
    absent = {"response": None, "policy": POLICY, "context": dict(CONTEXT, staple_present=False)}
    assert check_staple(absent)["reason"] == "missing staple"