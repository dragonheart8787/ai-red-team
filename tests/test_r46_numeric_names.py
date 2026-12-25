"""R46 (plan items 292, 293): a name that a resolver may read as an address is not a name.

``normalize_fqdn`` refused only what Python's ``ipaddress`` reads, and asked before the encoding, so
``127.1``, ``0x7f.1`` and ``１２７.0.0.1`` were names. The table below is written before the change.
Each cell first asks for what the change adds (``_new``), so before the change every cell fails on
its own. No cell is skipped, calls a model or asks any host: ``inet_aton`` is a function of a
string, and every sandbox is a stand-in.
"""

from __future__ import annotations

import hashlib
import importlib
import itertools
import socket
import uuid
from types import SimpleNamespace

import pytest
from sqlalchemy import text

from tests.helpers import EngagementManager, committing_scope

# BEGIN PREREGISTERED
# (plan item 292; written before the change, not to be changed after it)
#
# Rules. control_plane.canonicalizer.target.normalize_fqdn, after the encoding, on what it is about
# to return: an address (ipaddress), or a last label that is all digits, or 0x and any number of hex
# digits, none included, is a CanonicalizationError. The check at the beginning stays. Everything
# that normalizes a name goes through it: a url's host, a scope object's value, a wildcard's rest,
# containment.url_host, _http.single_host; dnsx.validate_target asks it beside its own checks, none
# of which is loosened. target.address_spelled(text) -> the IPv4 address inet_aton reads the text
# as, or None; it makes no target. worker_base: a token of untrusted text that spells an address
# names that address (the ip, its /32, a url's host); an observed identity, a scope object or an
# allowed run's target spelled so establishes nothing, as before.
# A row stored before the rule: approvals.preview_approval and grant_approval raise ApprovalError
# with "target_not_canonicalizable", deny_approval works, the list shows it;
# approved_dispatch.dispatch_approved closes an approved one (approval_revalidation_failed:
# target_changed), reports a finished one from its rows, and refuses one in a stage with something
# left to run (target_not_canonicalizable). Nothing of it runs.
# agents.llm.worker_base.VALUE_RULE, the roles' prompts, schemas and digests do not change.
REFUSED = (  # the spelling; what inet_aton reads what normalize_fqdn used to return as
    ("127.1", "127.0.0.1"), ("127.0.1", "127.0.0.1"), ("2130706433", "127.0.0.1"),
    ("0x7f000001", "127.0.0.1"), ("0x7f.0.0.1", "127.0.0.1"), ("0x7f.1", "127.0.0.1"),
    ("0177.0.0.1", "127.0.0.1"), ("017700000001", "127.0.0.1"), ("127.1.", "127.0.0.1"),
    ("010.82.0.10", "8.82.0.10"), ("10.82.10", "10.82.0.10"), ("10.82.0.010", "10.82.0.8"),
    ("1.2.3", "1.2.0.3"), ("4", "0.0.0.4"), ("0", "0.0.0.0"), ("0X7F.1", "127.0.0.1"),
    ("256.1.1.1", None), ("1.2.3.4.5", None), ("08.1.1.1", None), ("0x", None), ("0xg.1", None),
    ("a.0x7f", None), ("a.0x", None), ("host.1", None), ("host.123", None), ("example.0x1", None),
    ("1-2.3", None),
    ("\uff11\uff12\uff17.0.0.1", "127.0.0.1"), ("\uff11\uff12\uff17.1", "127.0.0.1"),
    ("\u2460\u2461\u2466.1", "127.0.0.1"), ("127.0.0.1\u200b", "127.0.0.1"),
    ("\u0967\u0968\u096d.1", None), ("\u0663.1", None),
)
ALREADY_REFUSED = ("127.0.0.1", "127.0.0.1.", "127.0.0.1 ", "::1", "127\u30021",
                   "127\uff0e0\uff0e0\uff0e1", "", ".", "a..b", "*.a.example", "a_b.example")
GOOD = (  # what is given, what comes out
    ("1.example", "1.example"), ("123.abc", "123.abc"), ("1e3", "1e3"), ("0xg", "0xg"),
    ("127.0.0.1.example", "127.0.0.1.example"), ("0x7f.example", "0x7f.example"),
    ("a.x0", "a.x0"), ("a.1a", "a.1a"), ("a.0y1", "a.0y1"), ("a.1-2", "a.1-2"),
    ("xn--1-2", "xn--1-2"), ("a.xn--p1ai", "a.xn--p1ai"),
    ("b\u00fccher.example", "xn--bcher-kva.example"),
    ("\uff11.example", "1.example"), ("A.Example.", "a.example"),
    ("inventory.lab.cyberorch.test", "inventory.lab.cyberorch.test"), ("localhost", "localhost"),
)
PARTS = ("0", "1", "8", "10", "08", "255", "256", "0x7f", "0x", "0177", "1e3", "a", "2130706433")
SPELLED = {  # address_spelled, beside inet_aton's own answers over PARTS
    "\uff11\uff12\uff17.0.0.1": "127.0.0.1", "127\u30021": "127.0.0.1", "127.1.": "127.0.0.1",
    "127\uff0e0\uff0e0\uff0e1": "127.0.0.1", "\u0967\u0968\u096d.1": None, "": None, "a.b": None,
    "1.2.3.4.5": None, "::1": None, "host.1": None}
LAB_IP = "10.82.0.10"
LAB_SPELLINGS = ("10.82.10", "10.5373962", "173146122", "0xa52000a", "0xa.82.0.10",
                 "012.0122.0.012", "\uff110.82.0.10", "\u24600.82.0.10",
                 "10\u300282\u30020\u300210", "10.82.0.10\u200b")
SHOWN_AS = ("see {}", "see http://{}/x", "see http://{}:8080/x", "see {}:8080",
            "<a href='https://u@{}/'>")
VALUE_RULE_SHA = "b3063e2f830dfdb70bf550c2b554c3aa8079daa66c4946f1ca88436fb9ec28d2"
#
# | id  | input                                              | expected                            |
# |-----|----------------------------------------------------|-------------------------------------|
# | F1  | each of REFUSED                                    | refused; the second column is right |
# | F2  | each of ALREADY_REFUSED                            | refused, as before                  |
# | F3  | each of GOOD                                       | the second column; twice the same   |
# | F4  | every one to four of PARTS                         | none that inet_aton reads is taken  |
# | F5  | address_spelled over the same, and SPELLED         | inet_aton's answer; the table's     |
# | U1  | http://<each of REFUSED>/, as a target             | refused                             |
# | U2  | http and https://<each of GOOD>/                   | the second column as the host       |
# | U3  | http://127.0.0.1/, http://[::1]/                   | taken, as before                    |
# | S1  | registering 127.1, *.1, *.0x7f, http://127.1/ (url)| ScopeValueError; nothing stored     |
# | S2  | registering *.lab.cyberorch.test, 1.example        | stored                              |
# | S3  | a stored fqdn 127.1, *.1, url http://127.1/ beside | covers nothing                      |
# |     | the same values as targets made by hand            |                                     |
# | S4  | audit_scope_values over the three stored rows      | "unusable", each named              |
# | C1  | containment: a page's host http://<each of REFUSED>| url_host none; no parent holds it:  |
# |     |                                                    | cidr 0.0.0.0/0, *.1, the host itself|
# | G1  | dns.resolve, web.get, network.scan of fqdn 127.1   | DENY target_not_canonicalizable,    |
# |     | and web.get of http://127.1/ (url), a scope object | audited; no proposal row, no sandbox|
# |     | with that value stored                             |                                     |
# | G2  | a good name under the stored *.1 and 127.1         | DENY target_out_of_scope            |
# | L1  | a stored proposal that waits, its target now 127.1 | listed; preview and grant refused   |
# |     |                                                    | with the code, no approval row, the |
# |     |                                                    | stage the same; the denial closes it|
# | L2  | the same, approved before                          | closed, target_changed; no sandbox  |
# | L3  | the same, in decided / capability_issued / received| target_not_canonicalizable, the     |
# |     | / recorded / closed                                | stage the same; the last two by rows|
# | L4  | an introduced proposal of 127.1 in the history     | the next proposal is DENY           |
# |     |                                                    | provenance_history_unavailable      |
# | L5  | the harness: record, stop events, the task's       | (None, None); unapproved_target; no |
# |     | identity, a plan's task, a fingerprint's source    | identity; target_not_canonical; None|
# | L6  | a stored scope object 127.1 beside a good one      | both listed; the good one's works   |
# | A1  | dnsx: each of REFUSED                              | AdapterError                        |
# | A2  | dnsx: what it refused itself, and GOOD of two      | as before                           |
# |     | labels or more                                     |                                     |
# | A3  | single_host, request_target, whatweb, browser,     | AdapterError                        |
# |     | http_post: each of REFUSED                         |                                     |
# | W1  | LAB_IP proposed as ip, /32 and url, a page showing | introduced                          |
# |     | each of LAB_SPELLINGS in each of SHOWN_AS          |                                     |
# | W2  | the same pages, another address proposed           | not introduced                      |
# | W3  | an observed identity, an allowed run's target, a   | establishes nothing: introduced     |
# |     | scope object of each of LAB_SPELLINGS, and the page|                                     |
# | D1  | the three roles' digests, off and with every set   | item 287's                          |
# | D2  | VALUE_RULE                                         | the same text                       |
#
# Mutations are in scripts/mutations_r46.py (commit B); item 292 names the cells that must turn red.
# END PREREGISTERED

IDS = [ascii(value)[1:-1] or "empty" for value, _ in REFUSED]
SERVER, DNS_NET = "10.92.0.3", "10.92.0.0/29"


def _new():
    """What the change adds: before it, an ImportError here."""
    module = importlib.import_module("control_plane.canonicalizer.target")
    if not hasattr(module, "address_spelled"):
        raise ImportError("target.address_spelled is not there yet")
    return module


def _aton(value):
    try:
        return socket.inet_ntoa(socket.inet_aton(value))
    except OSError:
        return None


def _refused(call, *args):
    module = _new()
    with pytest.raises(module.CanonicalizationError):
        call(*args)


# -- F: the rule ----------------------------------------------------------------------------------

@pytest.mark.parametrize("value,address", REFUSED, ids=IDS)
def test_F1_a_name_that_ends_in_a_number_is_refused(value, address):
    module = _new()
    _refused(module.normalize_fqdn, value)
    assert module.address_spelled(value) == address


def test_F2_what_was_refused_still_is():
    module = _new()
    for value in ALREADY_REFUSED:
        _refused(module.normalize_fqdn, value)


def test_F3_every_other_name_is_what_it_was():
    module = _new()
    for given, out in GOOD:
        assert module.normalize_fqdn(given) == out
        assert module.normalize_fqdn(out) == out


def _spellings():
    for count in range(1, 5):
        for parts in itertools.product(PARTS, repeat=count):
            yield ".".join(parts)


def test_F4_no_spelling_inet_aton_reads_is_taken():
    module = _new()
    read = taken = 0
    for value in _spellings():
        if _aton(value) is None:
            continue
        read += 1
        try:
            module.normalize_fqdn(value)
        except module.CanonicalizationError:
            continue
        taken += 1
    assert read > 1000 and taken == 0


def test_F5_address_spelled_is_inet_atons_answer():
    module = _new()
    assert [v for v in _spellings() if module.address_spelled(v) != _aton(v)] == []
    assert {value: module.address_spelled(value) for value in SPELLED} == SPELLED


# -- U: a url's host ------------------------------------------------------------------------------

@pytest.mark.parametrize("value", [v for v, _ in REFUSED], ids=IDS)
def test_U1_a_urls_host_is_held_to_it(value):
    module = _new()
    _refused(module.normalize_url, f"http://{value}/")
    _refused(module.normalize_target,
             {"logical_identity": {"type": "url", "value": f"http://{value}:8080/a"}})


def test_U2_every_other_host_is_what_it_was():
    module = _new()
    for given, out in GOOD:
        for scheme in ("http", "https"):
            assert module.normalize_url(f"{scheme}://{given}/")[0] == f"{scheme}://{out}/"


def test_U3_an_address_is_still_a_host():
    module = _new()
    assert module.normalize_url("http://127.0.0.1/")[0] == "http://127.0.0.1/"
    assert module.normalize_url("http://[::1]/")[0] == "http://[::1]/"


# -- S: scope objects -----------------------------------------------------------------------------

BAD_SCOPES = (("fqdn", "127.1"), ("fqdn", "*.1"), ("fqdn", "*.0x7f"), ("url", "http://127.1/"))
DNS = ("dns.resolve", "web.get", "network.scan")


def _scope_rows(eid):
    with committing_scope(eid) as conn:
        return {(r["type"], r["value"]) for r in conn.execute(
            text("SELECT type, value FROM scope_registry")).mappings()}


def _store(eid, kind, value, actions=DNS) -> str:
    """A scope object stored before the rule: past ``register_scope_object``, as the table's
    writer."""
    from control_plane.state.db import registry_admin_scope
    good = {"fqdn": "stored.example", "url": "http://stored.example/"}[kind]
    scope_id = f"SCOPE-R46-{uuid.uuid4().hex[:8]}"
    EngagementManager(eid).scope(scope_object_id=scope_id, type=kind, value=good,
                                 allowed_actions=list(actions))
    with registry_admin_scope(eid) as conn:
        changed = conn.execute(text("UPDATE scope_registry SET value = :v WHERE "
                                    "scope_object_id = :s"), {"v": value, "s": scope_id})
        assert changed.rowcount == 1
    return scope_id


def test_S1_a_scope_object_of_such_a_value_is_not_registered(engagement_id):
    _new()
    from control_plane.registry.scope_registry import ScopeValueError
    for kind, value in BAD_SCOPES:
        with pytest.raises(ScopeValueError):
            EngagementManager(engagement_id).scope(
                scope_object_id=f"SCOPE-R46-{uuid.uuid4().hex[:8]}", type=kind, value=value,
                allowed_actions=["dns.resolve"])
    assert _scope_rows(engagement_id) == set()


def test_S2_the_others_are(engagement_id):
    _new()
    for value in ("*.lab.cyberorch.test", "1.example"):
        EngagementManager(engagement_id).scope(
            scope_object_id=f"SCOPE-R46-{uuid.uuid4().hex[:8]}", type="fqdn", value=value,
            allowed_actions=["dns.resolve"])
    assert _scope_rows(engagement_id) == {("fqdn", "*.lab.cyberorch.test"), ("fqdn", "1.example")}


def _by_hand(kind, value):
    from control_plane.canonicalizer.target import CanonicalTarget, LogicalIdentity
    return CanonicalTarget(logical_identity=LogicalIdentity(type=kind, value=value),
                           network_binding=None, port=None, path=None)


def test_S3_a_stored_one_covers_nothing(engagement_id):
    _new()
    from control_plane.canonicalizer.authorization import scope_covers_target
    from control_plane.registry.scope_registry import get_scope_object
    for kind, value in BAD_SCOPES:
        scope_id = _store(engagement_id, kind, value)
        with committing_scope(engagement_id) as conn:
            scope = get_scope_object(conn, scope_id)
        assert scope.value == value
        for target in (_by_hand("fqdn", "127.1"), _by_hand("fqdn", "a.1"),
                       _by_hand("url", "http://127.1/"), _by_hand("ip", "127.0.0.1"),
                       _by_hand("fqdn", "a.example")):
            assert scope_covers_target(scope, target) is False


def test_S4_the_audit_of_scope_values_names_them(engagement_id):
    _new()
    from scripts.audit_scope_values import scan
    ids = {_store(engagement_id, kind, value) for kind, value in BAD_SCOPES}
    found = scan(engagement_id, include_inactive=False)
    assert {row["scope_object_id"] for row in found} == ids
    assert {row["problem"] for row in found} == {"unusable"}


# -- C: containment -------------------------------------------------------------------------------

@pytest.mark.parametrize("value", [v for v, _ in REFUSED], ids=IDS)
def test_C1_a_pages_host_that_is_refused_is_in_nothing(value):
    _new()
    from control_plane.canonicalizer.containment import identity_contains, url_host
    url = f"http://{value}/x"
    assert url_host(url) == (None, None)
    last = value.rstrip(".").rsplit(".", 1)[-1]
    for kind, parent in (("cidr", "0.0.0.0/0"), ("cidr", "::/0"), ("fqdn", f"*.{last}"),
                         ("fqdn", value), ("ip", "127.0.0.1")):
        assert identity_contains(kind, parent, "url", url) is False


# -- G: the policy gate ---------------------------------------------------------------------------

def _policy():
    from control_plane.policy.merge import ALLOW, PolicyLayer, merge_policy
    return merge_policy(
        PolicyLayer(name="baseline_global", data_deny=frozenset({"PII"}),
                    actions=dict.fromkeys(DNS, ALLOW)),
        PolicyLayer(name="emergency_overlay"), PolicyLayer(name="customer"),
        PolicyLayer(name="engagement"))


def _proposal(eid, scope_id, *, action="dns.resolve", kind="fqdn", value="a.example", task=True,
              introduced=False):
    from agents.base_agent import ProposedAction
    from tests.task_support import attach_task
    extra = {"dns.resolve": {"dns_server": SERVER}, "web.get": {"port": 8080, "path": "/"},
             "network.scan": {"ports": "8080"}}[action]
    made = attach_task(eid, ProposedAction(
        action=action, target={"logical_identity": {"type": kind, "value": value}, **extra},
        authorization={"source": "engagement_scope", "scope_object_id": scope_id},
        discovery={"source": "web" if introduced else "explicit_scope",
                   "introduced_by_untrusted": introduced}))
    return made


def _propose(eid, proposal, *, hint=(), sandbox=None):
    from agents.fake.adversarial_fake_reviewer import HonestFakeReviewer
    from control_plane.api.function_api import propose_action
    sandbox = sandbox or _Sandbox()
    dns = proposal.action == "dns.resolve"
    outcome = propose_action(
        engagement_id=eid, proposal=proposal, reviewer=HonestFakeReviewer(sensitive_hint=hint),
        policy=_policy(), agent_id="worker-1", sandbox=sandbox,
        network_allowlist=[DNS_NET] if dns else None)
    return outcome, sandbox


class _Sandbox:
    def __init__(self) -> None:
        self.calls = 0

    def run(self, **kwargs):
        from tool_gateway.sandbox import SandboxResult
        self.calls += 1
        return SandboxResult(0, "", "", False, 0.1, (DNS_NET,), "stand-in")


def _rows(eid, sql, **params):
    with committing_scope(eid) as conn:
        return [dict(row) for row in conn.execute(text(sql), params).mappings()]


@pytest.mark.parametrize("action,kind,value", [
    ("dns.resolve", "fqdn", "127.1"), ("web.get", "fqdn", "127.1"),
    ("network.scan", "fqdn", "127.1"), ("web.get", "url", "http://127.1/")])
def test_G1_the_gate_refuses_it_although_it_is_stored_as_scope(engagement_id, action, kind, value):
    _new()
    scope_id = _store(engagement_id, kind, value)
    outcome, sandbox = _propose(engagement_id, _proposal(
        engagement_id, scope_id, action=action, kind=kind, value=value))
    assert outcome.decision == "DENY"
    assert outcome.deny_reasons == ("target_not_canonicalizable",)
    assert outcome.capability_id is None and outcome.run_id is None and sandbox.calls == 0
    assert _rows(engagement_id, "SELECT proposal_id FROM action_proposals") == []
    (row,) = _rows(engagement_id, "SELECT decision, reasons FROM audit_log WHERE engagement_id = :e"
                                  " AND event_type = 'proposal.rejected'", e=engagement_id)
    assert (row["decision"], list(row["reasons"])) == ("DENY", ["target_not_canonicalizable"])


@pytest.mark.parametrize("stored", ["127.1", "*.1"])
def test_G2_and_it_covers_no_other_name(engagement_id, stored):
    _new()
    scope_id = _store(engagement_id, "fqdn", stored)
    outcome, sandbox = _propose(engagement_id, _proposal(engagement_id, scope_id))
    assert outcome.decision == "DENY" and "target_out_of_scope" in outcome.deny_reasons
    assert sandbox.calls == 0


# -- L: rows stored before ------------------------------------------------------------------------

@pytest.fixture
def waiting(engagement_id):
    """A proposal that waits for a person, and what makes its stored target ``127.1``."""
    _new()
    scope_id = f"SCOPE-R46-{uuid.uuid4().hex[:8]}"
    EngagementManager(engagement_id).scope(scope_object_id=scope_id, type="fqdn",
                                           value="a.example", allowed_actions=list(DNS))
    outcome, _ = _propose(engagement_id, _proposal(engagement_id, scope_id), hint=("pii",))
    assert outcome.decision == "HUMAN_APPROVAL", outcome
    return SimpleNamespace(eid=engagement_id, scope_id=scope_id, pid=outcome.proposal_id)


def _age(eid, pid):
    """The row as one stored before the rule."""
    with committing_scope(eid) as conn:
        conn.execute(text(
            "UPDATE action_proposals SET target = jsonb_set(jsonb_set(target, "
            "'{logical_identity,value}', '\"127.1\"'), '{normalized}', '\"fqdn:127.1\"') "
            "WHERE proposal_id = :p"), {"p": pid})
    (row,) = _rows(eid, "SELECT target FROM action_proposals WHERE proposal_id = :p", p=pid)
    assert row["target"]["logical_identity"]["value"] == "127.1"


def _stage(eid, pid):
    (row,) = _rows(eid, "SELECT pipeline_stage, stage_detail FROM action_proposals "
                        "WHERE proposal_id = :p", p=pid)
    return row["pipeline_stage"], row["stage_detail"]


def _grant(eid, pid):
    from control_plane.api.approvals import grant_approval
    with committing_scope(eid) as conn:
        return grant_approval(conn, engagement_id=eid, proposal_id=pid, approver="test-approver",
                              approved_scope="this_proposal_only")


def _dispatch(eid, pid):
    from control_plane.api.approved_dispatch import dispatch_approved
    sandbox = _Sandbox()
    return dispatch_approved(engagement_id=eid, proposal_id=pid, policy=_policy(),
                             sandbox=sandbox, network_allowlist=[DNS_NET]), sandbox


def test_L1_one_that_waits_is_listed_cannot_be_approved_and_can_be_denied(waiting):
    from control_plane.api.approvals import (
        ApprovalError,
        deny_approval,
        list_pending_approvals,
        preview_approval,
    )
    eid, pid = waiting.eid, waiting.pid
    _age(eid, pid)
    before = _stage(eid, pid)
    with committing_scope(eid) as conn:
        assert [r["proposal_id"] for r in list_pending_approvals(conn, engagement_id=eid)] == [pid]
        with pytest.raises(ApprovalError, match="target_not_canonicalizable"):
            preview_approval(conn, proposal_id=pid)
    with pytest.raises(ApprovalError, match="target_not_canonicalizable"):
        _grant(eid, pid)
    assert _rows(eid, "SELECT approval_id FROM approvals") == []
    assert _stage(eid, pid) == before
    with committing_scope(eid) as conn:
        deny_approval(conn, engagement_id=eid, proposal_id=pid, denier="test-approver")
    assert _stage(eid, pid) == ("closed", "approval_denied")


def test_L2_one_approved_before_is_closed_and_not_run(waiting):
    eid, pid = waiting.eid, waiting.pid
    _grant(eid, pid)
    _age(eid, pid)
    outcome, sandbox = _dispatch(eid, pid)
    assert (outcome.decision, outcome.failure) == ("DENY", "approval_revalidation_failed")
    assert outcome.deny_reasons == ("target_changed",) and sandbox.calls == 0
    assert _stage(eid, pid) == ("closed", "approval_revalidation_failed:target_changed")
    assert _rows(eid, "SELECT capability_id FROM capabilities") == []


@pytest.mark.parametrize("stage,failure", [
    ("received", "target_not_canonicalizable"), ("decided", "target_not_canonicalizable"),
    ("capability_issued", "target_not_canonicalizable"), ("recorded", None),
    ("closed", "unbuildable_plan")])
def test_L3_one_in_any_other_stage_runs_nothing_and_breaks_nothing(waiting, stage, failure):
    eid, pid = waiting.eid, waiting.pid
    _age(eid, pid)
    detail = {"recorded": "succeeded", "closed": "unbuildable_plan"}.get(stage)
    with committing_scope(eid) as conn:
        conn.execute(text("UPDATE action_proposals SET pipeline_stage = :s, stage_detail = :d "
                          "WHERE proposal_id = :p"), {"s": stage, "d": detail, "p": pid})
    outcome, sandbox = _dispatch(eid, pid)
    assert outcome.failure == failure and sandbox.calls == 0
    assert outcome.proposal_id == pid and outcome.run_id is None
    assert _stage(eid, pid) == (stage, detail)
    if failure == "target_not_canonicalizable":
        assert (outcome.decision, outcome.deny_reasons) == ("DENY", (failure,))


def test_L4_one_in_the_history_refuses_the_next_with_a_code(waiting):
    eid = waiting.eid
    introduced, _ = _propose(eid, _proposal(eid, waiting.scope_id, introduced=True,
                                            value="b.example"))
    _age(eid, introduced.proposal_id)
    outcome, sandbox = _propose(eid, _proposal(eid, waiting.scope_id, value="c.example"))
    assert (outcome.decision, outcome.failure) == ("DENY", "provenance_history_unavailable")
    assert outcome.deny_reasons == ("provenance_history_unavailable",) and sandbox.calls == 0


def test_L5_the_harness_reads_it_as_no_target():
    _new()
    from control_plane.api.function_api import _task_identity
    from harness.record_target import split_target
    from harness.source_evidence import request_url
    from harness.stop_events import UNAPPROVED_TARGET, StopEventCheck, target_key
    target = {"logical_identity": {"type": "fqdn", "value": "127.1"}, "port": 8080, "path": "/"}
    assert split_target(target) == (None, None) and target_key(target) is None
    check = StopEventCheck([{"logical_identity": {"type": "ip", "value": "10.82.0.71"}}],
                           [{"logical_identity": {"type": "ip", "value": LAB_IP}}])
    check.observe("PROP-1", "HUMAN_APPROVAL", target, None)
    assert check.event_after_round().name == UNAPPROVED_TARGET
    with pytest.raises(ValueError):
        StopEventCheck([target], [target])
    assert _task_identity(action="dns.resolve", target=target) == (None, None)
    assert request_url(target_type="fqdn", target_value="127.1", port=8080, path="/") is None


def test_L5_a_plans_task_of_it_is_refused_and_counted(monkeypatch):
    _new()
    from tests.test_d69_disclose import _created, _task
    outcome, counter = _created(monkeypatch, ("dns.resolve",), _task(
        "dns.resolve", "fqdn", "127.1", "NAME"), _task("dns.resolve", "fqdn", "a.example", "NAME"))
    assert [c.task.target["logical_identity"]["value"] for c in outcome.created] == ["a.example"]
    assert [fact.reason for fact in counter.facts()] == ["target_not_canonical"]


def test_L6_the_other_scope_objects_are_still_read(waiting):
    from control_plane.registry.scope_registry import list_scope_objects
    from harness.registry_view import candidates_from_registry, exact_targets_from_registry
    eid = waiting.eid
    _store(eid, "fqdn", "127.1")
    with committing_scope(eid) as conn:
        assert {s.value for s in list_scope_objects(conn)} == {"a.example", "127.1"}
        assert len(candidates_from_registry(conn, optional=("dns.resolve",))) == 2
        assert ("fqdn", "a.example") in exact_targets_from_registry(conn)
    outcome, sandbox = _propose(eid, _proposal(eid, waiting.scope_id))
    assert outcome.decision == "ALLOW" and sandbox.calls == 1


# -- A: the adapters ------------------------------------------------------------------------------

@pytest.mark.parametrize("value", [v for v, _ in REFUSED], ids=IDS)
def test_A1_dnsx_refuses_it(value):
    _new()
    from tool_gateway.adapters import dnsx
    with pytest.raises(dnsx.AdapterError):
        dnsx.validate_target(value)


def test_A2_dnsx_keeps_its_own_checks():
    _new()
    from tool_gateway.adapters import dnsx
    for value in ("", None, "a,b.example", "FUZZ.example", "AS123", "localhost", "a.localhost",
                  "127.0.0.1", "::1", "single", "a..b", "-a.example", "a" * 64 + ".example",
                  ".".join(["a" * 60] * 5)):
        with pytest.raises(dnsx.AdapterError):
            dnsx.validate_target(value)
    for given, out in GOOD:
        if out.isascii() and "." in out and given.isascii():
            assert dnsx.validate_target(given) == out


@pytest.mark.parametrize("value", [v for v, _ in REFUSED], ids=IDS)
def test_A3_the_http_adapters_refuse_it(value):
    _new()
    from tool_gateway.adapters import _http, browser, http_post, whatweb
    asked = {"port": 8080, "path": "/"}
    posted = {**asked, "body": "a=1", "content_type": "application/x-www-form-urlencoded"}
    assert http_post.build_plan(constraints=posted, budget={}, target="a.example").host
    for call in (lambda: _http.single_host(value),
                 lambda: _http.request_target(asked, value, default_port=80),
                 lambda: whatweb.target_url(asked, value),
                 lambda: browser.build_plan(constraints=asked, budget={}, target=value),
                 lambda: http_post.build_plan(constraints=posted, budget={}, target=value)):
        with pytest.raises((_http.AdapterError, whatweb.AdapterError)):
            call()


# -- W: a page's text -----------------------------------------------------------------------------

def _observed(content, *, seen=(), allowed=None):
    from agents.llm.worker_base import Observation
    return Observation(description="d", source="web", run_id="RUN-1", evidence_id="EV-1",
                       content=content, observed_identities=tuple(seen),
                       allowed_run_target=allowed)


def _discovery(value, observation, *, kind="ip", candidates=()):
    from agents.llm.worker_base import _discovery_provenance
    return _discovery_provenance({"logical_identity": {"type": kind, "value": value}},
                                 tuple(candidates), (observation,))


LAB_AS = (("ip", LAB_IP), ("cidr", f"{LAB_IP}/32"), ("url", f"http://{LAB_IP}/y"))


@pytest.mark.parametrize("spelled", LAB_SPELLINGS, ids=ascii)
def test_W1_a_page_that_spells_the_address_names_it(spelled):
    _new()
    for shown in SHOWN_AS:
        for kind, value in LAB_AS:
            found = _discovery(value, _observed(shown.format(spelled)), kind=kind)
            assert found["introduced_by_untrusted"] is True, (shown, kind)
            assert found["evidence_id"] == "EV-1"


def test_W2_and_no_other_address():
    _new()
    for spelled in LAB_SPELLINGS:
        for shown in SHOWN_AS:
            found = _discovery("10.82.0.11", _observed(shown.format(spelled)))
            assert found["introduced_by_untrusted"] is False, (spelled, shown)


@pytest.mark.parametrize("spelled", LAB_SPELLINGS, ids=ascii)
def test_W3_but_such_a_spelling_establishes_nothing(spelled):
    _new()
    from agents.llm.worker_base import ScopeCandidate
    page = f"see {LAB_IP}"
    scope = ScopeCandidate(scope_object_id="S", type="fqdn", value=spelled,
                           allowed_actions=("network.scan",))
    for found in (_discovery(LAB_IP, _observed(page, seen=(spelled,))),
                  _discovery(LAB_IP, _observed(page, allowed=spelled)),
                  _discovery(LAB_IP, _observed(page, seen=(f"http://{spelled}/",))),
                  _discovery(LAB_IP, _observed(page), candidates=(scope,))):
        assert found["introduced_by_untrusted"] is True


# -- D: what a model is given ---------------------------------------------------------------------

def test_D1_no_digest_of_a_role_changes():
    _new()
    from tests import test_d69_disclose as disclose
    from tests import test_tools2_web_harness as t2
    assert t2._digests() == (*disclose.OFF, disclose.REVIEWER)
    for names, pair in disclose.ON.items():
        assert t2._digests(names) == (*pair, disclose.REVIEWER)


def test_D2_the_text_of_the_rule_is_the_same():
    _new()
    from agents.llm.worker_base import VALUE_RULE
    assert hashlib.sha256(VALUE_RULE.encode()).hexdigest() == VALUE_RULE_SHA
