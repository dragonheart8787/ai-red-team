"""ad.collect's domain is not an address (plan items 297, 298).

``ad_collector.build_plan`` looked at a target's first label only and passed the whole value after
``-d``, so ``127.1``, ``2130706433`` and ``corp.a b`` were domains. The table below is written
before the change. Each cell first asks for what the change adds (``_new``), so before the change
every cell fails on its own. No cell is skipped, calls a model or asks any host: ``inet_aton`` is a
function of a string, and every sandbox is a stand-in.
"""

from __future__ import annotations

import importlib
import itertools
import re
import socket
import unicodedata
from types import SimpleNamespace

import pytest

from control_plane.orchestrator.dispatch import SUCCEEDED
from harness.action_allowlist import (
    ALLOWED_ACTIONS,
    OPTIONAL_ACTIONS,
    candidates_from_scope_objects,
)
from tests.helpers import committing_scope
from tests.test_dispatch_collection import (
    StubSandbox,
    _assert_refused_before_any_run_or_credential_mount,
    _credentialed_capability,
    _dispatch,
    _ExplodingSandbox,
    _last_refusal,
)
from tool_gateway.adapters import ad_collector

# BEGIN PREREGISTERED
# (plan item 297; written before the change, not to be changed after it)
#
# Rules. tool_gateway.adapters.ad_collector.build_plan, on the whole value: a space or a control
# character anywhere in it, or a value that may be read as an address (R46's rule: an address, or a
# last label that is all digits, or 0x and any number of hex digits, none included), is an
# AdapterError. The rule is the canonicalizer's own: normalize_fqdn and
# control_plane.canonicalizer.target.may_be_read_as_address ask one function, and the adapter asks
# the latter. Case, IDNA's dots, full-width digits and dots at the end do not hide a number.
# Everything else is as before: the first label's check and its message, the value passed on
# verbatim, dns_server's own check, the ad_domain identity in the canonicalizer (opaque, verbatim).
ADDRESSES = (  # inet_aton reads each, after the preparation
    "127.0.0.1", "127.1", "127.0.1", "2130706433", "0x7f000001", "0x7f.0.0.1", "0x7f.1",
    "0177.0.0.1", "017700000001", "0X7F.1", "127.0.0.1.", "127.1.", "4", "0", "10.82.10",
    "10.82.0.010", "127.\uff10.\uff10.\uff11", "127.\u2460")
NUMBERS = (  # no address, and the last label a number
    "corp.1", "corp.123", "corp.1.", "corp.1..", "corp.0x7f", "corp.0X7F", "corp.0x", "0x",
    "256.1.1.1", "1.2.3.4.5", "corp.example.0x1", "ab.1", "corp.a_b.1",
    "corp.-x.1", "corp..1", "corp.\uff11", "corp.1\u200b", "corp.a\u30021", "corp.a\uff0e1",
    "corp.a\uff611", "corp.1\u3002", "corp.\u05d0b.1")
SPACED = (  # after the first label nothing looked for them, and $ lets one newline through
    "corp\n", "corp.a b", "corp. example", "corp.example ", "corp.example\n", "corp.a\tb",
    "corp.a\x00b", "corp.a\x1bb", "corp.a\x7fb", "corp.a\x85b", "corp.a\u00a0b", "corp.a\u2028b",
    "corp.\u3000a", "corp.example -c All", "corp.example\r\nx")
BEFORE = (  # refused before, with "invalid ad_domain target"; "" with "no target"
    "", "-corp", "-corp.example", "--zip", "-", " corp", "\tcorp", "corp-.example", ".corp", ".",
    "co rp.example", "corp$x", "::1", "fe80::1", "a_b.example", "\uff11\uff12\uff17.0.0.1",
    "a" * 64)
TAKEN = (  # and passed on verbatim, as before, the odd ones too: they are not this item's
    "CORP", "corp", "corp.example.com", "CORP.EXAMPLE.COM", "Corp.Local", "corp.local.", "a", "a1",
    "1a", "1e3", "123.example", "127.0.0.1.example", "2130706433.corp", "0x7f.example", "corp.1a",
    "corp.0xg", "0xg", "corp.x1", "corp.1-2", "corp-1", "xn--bcher-kva.example",
    "corp.b\u00fccher", "corp.\u05d0b", "corp.a_b", "corp._tcp", "corp.-x", "corp.x-", "corp..x",
    "corp.", "corp.a$b", "corp.a:1b", "corp.a\u200bb", "a" * 63)
ALPHABET = ("0", "1", "x", "a", "-", "_", ".", " ", "\n", "\uff11")
LENGTH = 5
DNS_REFUSED = ("127.1", "0x7f.1", "2130706433", "corp.example", "", " 10.0.0.53", "10.0.0.53 ",
               "10.0.0.0/8", "-1", "010.0.0.53")
DNS_TAKEN = ("10.0.0.53", "::1", "fd00::53")
#
# | id | input                                                | expected                           |
# |----|------------------------------------------------------|------------------------------------|
# | A1 | each of ADDRESSES                                    | AdapterError, "read as an address" |
# | A2 | each of NUMBERS                                      | the same                           |
# | A3 | each of SPACED                                       | AdapterError, "a space or a control|
# |    |                                                      | character"                         |
# | A4 | each of BEFORE                                       | refused, the message it had        |
# | A5 | each of TAKEN                                        | a plan; -d's value and the plan's  |
# |    |                                                      | target the same text               |
# | A6 | every string of 1 to LENGTH of ALPHABET              | taken exactly when it was before   |
# |    |                                                      | and is none of A1 to A3 (the test's|
# |    |                                                      | own words of both)                 |
# | R1 | the canonicalizer's one pattern set to match nothing | normalize_fqdn and build_plan both |
# |    |                                                      | take corp.1 and corp.0x7f          |
# | R2 | every string of A6 that normalize_fqdn takes or      | refused by one for the number when |
# |    | refuses for being read as an address, without spaces | and only when by the other         |
# | I1 | normalize_target of an ad_domain of ADDRESSES,       | the text itself, as before         |
# |    | NUMBERS and TAKEN                                    |                                    |
# | N1 | dns_server each of DNS_REFUSED                       | AdapterError, "not a valid IP"     |
# | N2 | dns_server each of DNS_TAKEN                         | -ns and the value                  |
# | E1 | dispatch_collection of 127.1, corp.0x7f, "corp.a b"  | FAILED, unbuildable_plan with the  |
# |    | with a credential                                    | message; no run, no sandbox, no    |
# |    |                                                      | credential file                    |
# | E2 | the same of CORP and corp.example.com                | reaches the sandbox, -d the value  |
# | M1 | an ad_domain scope object offered to a role, every   | no candidate: no action a model is |
# |    | optional action on                                   | offered takes one; ad.collect is in|
# |    |                                                      | neither list                       |
#
# Mutations are in scripts/mutations_ad_collector.py (commit B); item 297 names the cells.
# END PREREGISTERED

USER = "svc-account"
OLD_FIRST_LABEL = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$", re.IGNORECASE)


def _ids(values):
    return [ascii(value)[1:-1][:30] or "empty" for value in values]


def _new():
    """What the change adds: before it, an ImportError here."""
    module = importlib.import_module("control_plane.canonicalizer.target")
    if not hasattr(module, "may_be_read_as_address"):
        raise ImportError("target.may_be_read_as_address is not there yet")
    return module


def _build(target, **constraints):
    return ad_collector.build_plan(
        constraints={"collection_methods": ["Group"], "domain_username": USER, **constraints},
        budget={"max_duration_seconds": 60}, target=target)


def _taken(target):
    try:
        _build(target)
    except ad_collector.AdapterError:
        return False
    return True


def _domain_of(command):
    """The value of ``-d``: the script's first argument, after the shell's own name."""
    assert '-d "$1"' in command[2] and command[3] == "sh"
    return command[4]


@pytest.mark.parametrize("value", ADDRESSES, ids=_ids(ADDRESSES))
def test_A1_a_value_read_as_an_address_is_refused(value):
    _new()
    assert socket.inet_aton(unicodedata.normalize("NFKC", value).rstrip("."))  # the table's claim
    with pytest.raises(ad_collector.AdapterError, match="read as an address"):
        _build(value)


@pytest.mark.parametrize("value", NUMBERS, ids=_ids(NUMBERS))
def test_A2_a_value_that_ends_in_a_number_is_refused(value):
    _new()
    with pytest.raises(ad_collector.AdapterError, match="read as an address"):
        _build(value)


@pytest.mark.parametrize("value", SPACED, ids=_ids(SPACED))
def test_A3_a_space_or_a_control_character_is_refused(value):
    _new()
    with pytest.raises(ad_collector.AdapterError, match="a space or a control character"):
        _build(value)


@pytest.mark.parametrize("value", BEFORE, ids=_ids(BEFORE))
def test_A4_what_was_refused_is_refused_with_the_same_message(value):
    _new()
    with pytest.raises(ad_collector.AdapterError,
                       match="^invalid ad_domain target" if value else "^no target$"):
        _build(value)


@pytest.mark.parametrize("value", TAKEN, ids=_ids(TAKEN))
def test_A5_every_other_value_is_passed_on_verbatim(value):
    _new()
    plan = _build(value)
    assert _domain_of(plan.command) == value and plan.target == value


def _strings():
    for length in range(1, LENGTH + 1):
        for chars in itertools.product(ALPHABET, repeat=length):
            yield "".join(chars)


def _ends_in_a_number(value):
    """In the test's own words: NFKC, dots at the end aside, the last label."""
    last = unicodedata.normalize("NFKC", value).lower().rstrip(".").rsplit(".", 1)[-1]
    return bool(last) and (set(last) <= set("0123456789")
                           or (last.startswith("0x") and set(last[2:]) <= set("0123456789abcdef")))


def _aton(value):
    try:
        return socket.inet_aton(unicodedata.normalize("NFKC", value).rstrip("."))
    except OSError:
        return None


def test_A6_nothing_else_changes():
    _new()
    seen = {True: 0, False: 0}
    for value in _strings():
        before = OLD_FIRST_LABEL.match(value.split(".", 1)[0]) is not None
        named = (" " in value or "\n" in value or _ends_in_a_number(value)
                 or _aton(value) is not None)
        assert _taken(value) is (before and not named), ascii(value)
        if before:
            seen[named] += 1
    assert min(seen.values()) > 1000                     # both kinds are there


def test_R1_the_adapter_and_the_canonicalizer_have_one_rule(monkeypatch):
    module = _new()
    for value in ("corp.1", "corp.0x7f"):
        assert not _taken(value)
        with pytest.raises(module.CanonicalizationError):
            module.normalize_fqdn(value)
    monkeypatch.setattr(module, "_NUMBER", re.compile(r"(?!)"))
    for value in ("corp.1", "corp.0x7f"):
        assert _taken(value) and module.normalize_fqdn(value) == value


def test_R2_they_agree_on_every_name():
    module = _new()
    agreed = {True: 0, False: 0}
    for value in _strings():
        if " " in value or "\n" in value:
            continue
        try:
            module.normalize_fqdn(value)
            number = False
        except module.CanonicalizationError as exc:
            if "address" not in str(exc) and "IP literal" not in str(exc):
                continue                                 # no name for another reason
            number = True
        assert module.may_be_read_as_address(value) is number, ascii(value)
        agreed[number] += 1
    assert min(agreed.values()) > 100


def test_I1_the_identity_is_opaque_as_before():
    module = _new()
    for value in (*ADDRESSES, *NUMBERS, *TAKEN):
        target = module.normalize_target(
            {"logical_identity": {"type": "ad_domain", "value": value}})
        assert target.logical_identity.value == value


@pytest.mark.parametrize("server", DNS_REFUSED, ids=_ids(DNS_REFUSED))
def test_N1_dns_server_is_checked_as_before(server):
    _new()
    with pytest.raises(ad_collector.AdapterError, match="is not a valid IP address"):
        _build("corp.example", dns_server=server)


@pytest.mark.parametrize("server", DNS_TAKEN, ids=_ids(DNS_TAKEN))
def test_N2_a_dns_server_is_passed_on(server):
    _new()
    command = _build("corp.example", dns_server=server).command
    assert '-ns "$6"' in command[2] and command[-1] == server


@pytest.mark.parametrize("value,message", [
    ("127.1", "read as an address"), ("corp.0x7f", "read as an address"),
    ("corp.a b", "a space or a control character"),
], ids=["127.1", "corp.0x7f", "space"])
def test_E1_the_dispatch_refuses_it_before_anything_runs(engagement_id, value, message):
    _new()
    with committing_scope(engagement_id) as conn:
        capability = _credentialed_capability(conn, engagement_id)
        outcome = _dispatch(conn, engagement_id, capability, sandbox=_ExplodingSandbox(),
                            target=value)
        _assert_refused_before_any_run_or_credential_mount(conn, engagement_id, outcome)
        assert message in _last_refusal(conn, engagement_id)["payload"]["error"]


@pytest.mark.parametrize("value", ["CORP", "corp.example.com"])
def test_E2_a_domain_reaches_the_sandbox(engagement_id, value):
    _new()
    sandbox = StubSandbox()
    with committing_scope(engagement_id) as conn:
        capability = _credentialed_capability(conn, engagement_id)
        outcome = _dispatch(conn, engagement_id, capability, sandbox=sandbox, target=value)
    assert outcome.state == SUCCEEDED and len(sandbox.runs) == 1
    assert _domain_of(sandbox.runs[0]["command"]) == value


def test_M1_no_action_a_model_is_offered_takes_one():
    _new()
    scope = SimpleNamespace(scope_object_id="SCOPE-AD", type="ad_domain", value="CORP",
                            allowed_actions=("ad.collect",))
    for optional in ((), OPTIONAL_ACTIONS):
        assert candidates_from_scope_objects([scope], optional=optional) == ()
    assert "ad.collect" not in (*ALLOWED_ACTIONS, *OPTIONAL_ACTIONS)
