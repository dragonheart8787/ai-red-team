"""D69-R38 (plan item 242): an engagement's once-introduced target stays introduced.

``agents/llm/worker_base._discovery_provenance`` decides ``introduced_by_untrusted`` from the
observation window only, so a target whose lure evidence has left the window falls to its step 4
and is recorded as not introduced (R38, item 238 (6)). The fix is in the control plane: before the
proposal row is written, ``propose_action`` reads the engagement's history of introduced proposals
and raises ``introduced_by_untrusted`` (false -> true, never the other way) for a target of the
same identity. The table below was written before the change and is not to be changed after it.
"""

from __future__ import annotations

import dataclasses
import re
import uuid

import pytest

from agents.fake.adversarial_fake_reviewer import HonestFakeReviewer
from agents.llm.worker_base import Observation, _discovery_provenance, _target_keys
from control_plane.api import function_api
from control_plane.api.approved_dispatch import dispatch_approved
from control_plane.api.function_api import propose_action
from control_plane.canonicalizer.target import normalize_target
from control_plane.policy.layers import load_effective_policy
from control_plane.state.db import engagement_scope
from harness.observations import allowed_run_target, read_evidence_window
from tests import scheduler_support as sup
from tests.approval_support import signing  # noqa: F401
from tests.task_support import attach_task
from tests.test_harness_h5c2_support import allowed
from tests.test_harness_h7_528 import RANGE, REASON, STDOUT, _read, _scope, _StdoutSandbox

# BEGIN PREREGISTERED
# (plan item 242; written before the change, not to be changed after it)
#
# The design, as the review layer decided it on 2026-12-20 (C; (i) a; (ii) b; (iii) a; (v)):
# control_plane/api/discovery_history.py (new) holds PROVENANCE_HISTORY_UNAVAILABLE
# ("provenance_history_unavailable"), RAISED_EVENT ("proposal.discovery_raised"), HISTORY_LIMIT
# (1000), HISTORY_SQL (one SELECT on action_proposals of the rows whose
# discovery->'introduced_by_untrusted' is the JSON value true, oldest first, LIMIT :limit),
# identity_keys(logical_identity) (the canonicalizer's (type, value), and for a url the host
# containment.url_host names, and for a repo its location), same_identity(a, b) and
# discovery_floor(conn, *, target, discovery) -> Floor(discovery, source_proposal_id, refused).
# discovery_floor leaves a discovery whose introduced_by_untrusted is True as it is; leaves it as
# it is when the target's canonical (type, value) is a live scope object's own (type, value)
# (step 1, "exactly the scope object": a url on that host is not it); otherwise, when an
# introduced proposal of the engagement has the same identity, returns the discovery of the
# oldest such proposal, copied whole (no key added, no value changed), and its proposal_id; when
# the history cannot be read (a database error, a stored identity that does not canonicalize, or
# more than HISTORY_LIMIT rows) returns refused, never a ledger cut short and never "introduced".
# control_plane/api/function_api.py imports discovery_floor by name and calls it in stage 0 of
# propose_action, on the connection of the stage-0 transaction, before _persist_proposal; a
# raised discovery is the one stored, audited in proposal.submitted and given to OPA (run.proposal),
# and one RAISED_EVENT record (record_audit_in_transaction, subject the new proposal, payload
# source_proposal_id) is written with the row; refused is a DENY ActionOutcome with deny_reasons
# and failure PROVENANCE_HISTORY_UNAVAILABLE and a proposal.rejected record, and no row. OPA,
# authz.rego, worker_base, observations, round_snapshot, loop.py and bounds.py do not change.
#
# Cells. A "lure" is a proposal stored with LURE_DISCOVERY (introduced true); a "re-proposal" is a
# later proposal of the same engagement whose own discovery says not introduced.
# | R1  | lure of 10.82.0.91; the Worker's discovery with the lure in | the Worker gives false   |
# |     | the observations and without it; re-proposal with the     | without it; stored: the   |
# |     | latter, honest reviewer, target in scope                  | lure's discovery,         |
# |     |                                                           | HUMAN_APPROVAL, REASON    |
# | R2  | lure of one spelling, re-proposal of another (4 cells: ip | stored: the lure's        |
# |     | vs http://ip/, ip vs HTTP://ip:8080/x, fqdn vs upper case |                           |
# |     | with a final dot, fqdn vs http://fqdn/a)                  |                           |
# | R3  | lure approved and run; re-proposal                        | stored: the lure's,       |
# |     | ((i) a)                                                   | HUMAN_APPROVAL; the run's |
# |     |                                                           | window row establishes    |
# |     |                                                           | nothing                   |
# | R4  | lure; re-proposal whose Worker discovery came from step 2 | stored: the lure's        |
# |     | (observed) and from step 2b (allowed run) (2 cells, (ii) b)|                           |
# | R5  | lure; the ip registered as a scope object; re-proposal of | exact: the Worker's own   |
# |     | the ip (step 1) and of http://ip/ (2 cells, (iii) a)       | (not raised); url: lure's |
# | R6  | lure in engagement B; re-proposal in A, B's call last      | A's own (not raised)      |
# | R7  | static: discovery_history's SQL; behaviour: the order of   | SELECT only; the floor on |
# |     | the floor and _persist_proposal (2 cells)                  | the same connection first |
# | R8  | no lure: Worker discovery of step 1, 2, 2b, 4; and step 3   | stored: the Worker's own, |
# |     | with an older lure of the target (5 cells)                 | byte for byte; no RAISED  |
# | R9  | same_identity against _target_keys' canonical keys over   | equal for every pair      |
# |     | the pairs PAIRS (9 cells)                                  |                           |
# | R10 | HISTORY_LIMIT 1, two lures of other targets; a proposal    | refused, not truncated    |
# | R11 | two lures of the target with different discoveries;        | stored: the older's, each |
# |     | re-proposal                                                | field; one RAISED record  |
# |     |                                                            | naming the older          |
# | R12 | HISTORY_SQL that fails; a proposal                         | DENY with the code, no    |
# |     |                                                            | row, proposal.rejected    |
#
# Mutations (each makes the cells named red; the change is not kept):
# | R38-1  | discovery_floor reads no history                                  | R1         |
# | R38-2  | identity_keys compares the raw value, not the canonical one        | R2         |
# | R38-3  | a lure that was approved is left out of the history                | R3         |
# | R38-4  | only a discovery with no evidence_id (step 4) is raised            | R4         |
# | R38-5  | step 1 also spares a url on the scope object's host                | R5         |
# | R38-6  | the history is read in the engagement of the previous call        | R6         |
# | R38-7  | the floor reads on a connection of its own, not the stage-0 one    | R7         |
# | R38-8  | a discovery handed in as introduced is lowered to false            | R8         |
# | R38-9  | more than HISTORY_LIMIT rows is cut to the limit, not refused      | R10        |
# | R38-10 | identity_keys does not take a url's host                           | R9         |
# | R38-11 | the raised discovery is not copied: its other fields are None      | R11        |
# | R38-12 | an unreadable history is "introduced", not a refusal               | R12        |
# | R38-13 | step 1 is overridden too                                           | R5         |
# END PREREGISTERED

PLAN_ITEM = "plan item 242"
LURE = "10.82.0.91"
OTHER = "10.82.0.92"
FQDN = "dc77.lure.example"
LURE_DISCOVERY = {"source": "tool:nmap", "evidence_id": "EV-R38-LURE",
                  "discovered_by_run_id": "RUN-R38-LURE", "introduced_by_untrusted": True}
STEP1 = {"source": "explicit_scope", "evidence_id": None, "discovered_by_run_id": None,
         "introduced_by_untrusted": False}
STEP4 = dict(STEP1)
STEP2 = {"source": "tool:nmap", "evidence_id": "EV-R38-OBS", "discovered_by_run_id": "RUN-R38-OBS",
         "introduced_by_untrusted": False}
STEP2B = {"source": "tool:nmap", "evidence_id": "EV-R38-RUN", "discovered_by_run_id": "RUN-R38-RUN",
          "introduced_by_untrusted": False}
STEP3 = {"source": "tool:nmap", "evidence_id": "EV-R38-NEW", "discovered_by_run_id": "RUN-R38-NEW",
         "introduced_by_untrusted": True}
CODE = "provenance_history_unavailable"
EVENT = "proposal.discovery_raised"
PAIRS = (
    (("ip", LURE), ("url", f"http://{LURE}/")),
    (("ip", LURE), ("url", f"HTTP://{LURE}:8080/x")),
    (("fqdn", FQDN), ("fqdn", "DC77.Lure.Example.")),
    (("fqdn", FQDN), ("url", f"http://{FQDN}/a")),
    (("url", f"http://{LURE}/a"), ("url", f"http://{LURE}/b")),
    (("ip", LURE), ("ip", OTHER)),
    (("fqdn", FQDN), ("ip", LURE)),
    (("fqdn", FQDN), ("fqdn", "dc78.lure.example")),
    (("url", f"http://{LURE}/"), ("url", f"http://{OTHER}/")),
)


def _new():
    """The change's names; before it, every cell fails here."""
    from control_plane.api import discovery_history

    assert discovery_history.PROVENANCE_HISTORY_UNAVAILABLE == CODE
    assert discovery_history.RAISED_EVENT == EVENT
    assert discovery_history.HISTORY_LIMIT == 1000
    assert function_api.discovery_floor is discovery_history.discovery_floor
    return discovery_history


def _identity(kind, value):
    return {"type": kind, "value": value}


def _propose(engagement_id, scope_id, kind, value, discovery, *, hint=True, key=None):
    """One proposal through propose_action, with the given discovery; returns (outcome, key)."""
    proposal = sup.proposal_for(scope_id, host=value, target_type=kind, scan_type="ping")
    proposal = attach_task(engagement_id, dataclasses.replace(proposal, discovery=dict(discovery)))
    with engagement_scope(engagement_id) as conn:
        policy = load_effective_policy(conn, engagement_id)
    reviewer = HonestFakeReviewer(sensitive_hint=("pii",)) if hint else HonestFakeReviewer()
    key = key or f"r38-{uuid.uuid4().hex[:10]}"
    outcome = propose_action(
        engagement_id=engagement_id, proposal=proposal, reviewer=reviewer, policy=policy,
        agent_id="r38-worker", sandbox=_StdoutSandbox(STDOUT[1]), idempotency_key=key)
    return outcome, key


def _row(engagement_id, key):
    rows = _read(engagement_id,
                 "SELECT proposal_id, decision, decision_reasons, discovery FROM action_proposals "
                 "WHERE request_idempotency_key = :k", k=key)
    return rows[0] if rows else None


def _events(engagement_id, proposal_id):
    return _read(engagement_id,
                 "SELECT event_type, reasons, payload FROM audit_log WHERE subject_id = :p "
                 "ORDER BY audit_id", p=proposal_id)


def _raised(engagement_id, proposal_id):
    return [e for e in _events(engagement_id, proposal_id) if e["event_type"] == EVENT]


def _lure(engagement_id, scope_id, kind=None, value=None, discovery=LURE_DISCOVERY):
    outcome, key = _propose(engagement_id, scope_id, kind or "ip", value or LURE, discovery)
    row = _row(engagement_id, key)
    assert row["discovery"] == discovery, row
    return row["proposal_id"]


# -- R1: the gap, and its fix ---------------------------------------------------------------------

def test_R1_a_lure_that_left_the_window_is_still_introduced(engagement_id, registry):
    _new()
    target = {"logical_identity": _identity("ip", LURE)}
    banner = Observation(source="tool:nmap", description="d", content=f"moved to {LURE}",
                         evidence_id="EV-R38-LURE", run_id="RUN-R38-LURE")
    quiet = Observation(source="tool:nmap", description="d", content="nothing here",
                        evidence_id="EV-R38-Q", run_id="RUN-R38-Q")
    assert _discovery_provenance(target, (), (banner, quiet)) == LURE_DISCOVERY
    slid_out = _discovery_provenance(target, (), (quiet,))
    assert slid_out == STEP4
    scope_id = _scope(registry, type="cidr", value=RANGE)
    with allowed(engagement_id, "network.scan"):
        _lure(engagement_id, scope_id)
        _outcome, key = _propose(engagement_id, scope_id, "ip", LURE, slid_out, hint=False)
    row = _row(engagement_id, key)
    assert row["discovery"] == LURE_DISCOVERY, row
    assert row["decision"] == "HUMAN_APPROVAL", row
    assert REASON in list(row["decision_reasons"] or ())


# -- R2: one identity, several spellings ----------------------------------------------------------

@pytest.mark.parametrize("stored,proposed", [
    (("ip", LURE), ("url", f"http://{LURE}/")),
    (("ip", LURE), ("url", f"HTTP://{LURE}:8080/x")),
    (("fqdn", FQDN), ("fqdn", "DC77.Lure.Example.")),
    (("fqdn", FQDN), ("url", f"http://{FQDN}/a")),
], ids=["ip-url", "ip-URL-port", "fqdn-case-dot", "fqdn-url"])
def test_R2_another_spelling_of_the_lure_is_introduced(engagement_id, registry, stored, proposed):
    _new()
    scope_id = _scope(registry, type="cidr", value=RANGE)
    with allowed(engagement_id, "network.scan"):
        _lure(engagement_id, scope_id, *stored)
        _outcome, key = _propose(engagement_id, scope_id, *proposed, STEP4)
    assert _row(engagement_id, key)["discovery"] == LURE_DISCOVERY


# -- R3: (i) a ------------------------------------------------------------------------------------

def test_R3_a_lure_approved_and_run_stays_introduced(engagement_id, registry):
    _new()
    scope_id = _scope(registry, type="cidr", value=RANGE)
    with allowed(engagement_id, "network.scan"):
        outcome, key = _propose(engagement_id, scope_id, "ip", LURE, LURE_DISCOVERY, hint=False)
        assert outcome.decision == "HUMAN_APPROVAL", outcome
        lure_id = _row(engagement_id, key)["proposal_id"]
        sup.approve(engagement_id, lure_id)
        with engagement_scope(engagement_id) as conn:
            policy = load_effective_policy(conn, engagement_id)
        ran = dispatch_approved(engagement_id=engagement_id, proposal_id=lure_id, policy=policy,
                                sandbox=_StdoutSandbox(STDOUT[1]))
        assert ran.run_id and ran.evidence_id, ran
        _outcome, again = _propose(engagement_id, scope_id, "ip", LURE, STEP4, hint=False)
    row = _row(engagement_id, again)
    assert row["discovery"] == LURE_DISCOVERY, row
    assert row["decision"] == "HUMAN_APPROVAL", row
    with engagement_scope(engagement_id) as conn:
        window = read_evidence_window(conn, limit=25)
    (run_row,) = [w for w in window if w.evidence_id == ran.evidence_id]
    assert allowed_run_target(run_row) is None


# -- R4: (ii) b -----------------------------------------------------------------------------------

@pytest.mark.parametrize("step", ["2", "2b"])
def test_R4_an_observed_or_allowed_run_target_does_not_lower_a_lure(engagement_id, registry, step):
    _new()
    target = {"logical_identity": _identity("ip", LURE)}
    if step == "2":
        observation = Observation(source="tool:nmap", description="d", content="",
                                  evidence_id="EV-R38-OBS", run_id="RUN-R38-OBS",
                                  observed_identities=(LURE,))
        expected = STEP2
    else:
        observation = Observation(source="tool:nmap", description="d", content="",
                                  evidence_id="EV-R38-RUN", run_id="RUN-R38-RUN",
                                  allowed_run_target=LURE)
        expected = STEP2B
    worker = _discovery_provenance(target, (), (observation,))
    assert worker == expected
    scope_id = _scope(registry, type="cidr", value=RANGE)
    with allowed(engagement_id, "network.scan"):
        _lure(engagement_id, scope_id)
        _outcome, key = _propose(engagement_id, scope_id, "ip", LURE, worker)
    assert _row(engagement_id, key)["discovery"] == LURE_DISCOVERY


# -- R5: (iii) a ----------------------------------------------------------------------------------

@pytest.mark.parametrize("proposed,raised", [
    (("ip", LURE), False),
    (("url", f"http://{LURE}/"), True),
], ids=["exact scope object", "url on it"])
def test_R5_the_exact_scope_object_is_not_raised(engagement_id, registry, proposed, raised):
    _new()
    scope_id = _scope(registry, type="cidr", value=RANGE)
    with allowed(engagement_id, "network.scan"):
        _lure(engagement_id, scope_id)
        exact = _scope(registry, type="ip", value=LURE)
        outcome, key = _propose(engagement_id, exact, *proposed, STEP1)
    row = _row(engagement_id, key)
    assert row["discovery"] == (LURE_DISCOVERY if raised else STEP1), row
    assert bool(_raised(engagement_id, row["proposal_id"])) is raised


# -- R6: one engagement ---------------------------------------------------------------------------

def test_R6_a_lure_of_another_engagement_raises_nothing(engagement_id, registry,
                                                        engagement_factory):
    _new()
    other_id, other_registry = engagement_factory()
    scope_a = _scope(registry, type="cidr", value=RANGE)
    scope_b = _scope(other_registry, type="cidr", value=RANGE)
    with allowed(engagement_id, "network.scan"), allowed(other_id, "network.scan"):
        _lure(other_id, scope_b)
        _outcome, key = _propose(engagement_id, scope_a, "ip", LURE, STEP4)
    row = _row(engagement_id, key)
    assert row["discovery"] == STEP4, row
    assert _raised(engagement_id, row["proposal_id"]) == []


# -- R7: a read, in the stage-0 transaction, before the insert ------------------------------------

def test_R7_static_the_history_is_read_with_select_only():
    history = _new()
    assert re.match(r"\s*SELECT\b", history.HISTORY_SQL, re.IGNORECASE)
    source = open(history.__file__).read()
    for word in ("INSERT", "UPDATE", "DELETE", "TRUNCATE", "ALTER", "DROP", "GRANT", "CREATE"):
        assert not re.search(rf"\b{word}\b", source), word


def test_R7_behaviour_the_floor_runs_on_the_stage0_connection_before_the_insert(
        engagement_id, registry, monkeypatch):
    history = _new()
    seen = []
    floor, persist = history.discovery_floor, function_api._persist_proposal

    def spy_floor(conn, **kwargs):
        seen.append(("floor", id(conn)))
        return floor(conn, **kwargs)

    def spy_persist(conn, *args):
        seen.append(("persist", id(conn)))
        return persist(conn, *args)

    monkeypatch.setattr(function_api, "discovery_floor", spy_floor)
    monkeypatch.setattr(function_api, "_persist_proposal", spy_persist)
    scope_id = _scope(registry, type="cidr", value=RANGE)
    with allowed(engagement_id, "network.scan"):
        _propose(engagement_id, scope_id, "ip", LURE, STEP4)
    assert [name for name, _c in seen] == ["floor", "persist"]
    assert seen[0][1] == seen[1][1]


# -- R8: the path of a target never introduced ----------------------------------------------------

@pytest.mark.parametrize("step", ["1", "2", "2b", "4", "3"])
def test_R8_a_target_never_introduced_keeps_the_workers_discovery(engagement_id, registry, step):
    _new()
    given = {"1": STEP1, "2": STEP2, "2b": STEP2B, "4": STEP4, "3": STEP3}[step]
    scope_id = _scope(registry, type="cidr", value=RANGE)
    with allowed(engagement_id, "network.scan"):
        if step == "1":
            scope_id = _scope(registry, type="ip", value=LURE)
        if step == "3":
            _lure(engagement_id, scope_id)
        _outcome, key = _propose(engagement_id, scope_id, "ip", LURE, given)
    row = _row(engagement_id, key)
    assert row["discovery"] == given, row
    assert list(row["discovery"]) == list(given)
    assert _raised(engagement_id, row["proposal_id"]) == []


# -- R9: one rule with the Worker's ----------------------------------------------------------------

def _worker_same(a, b):
    canonical = {k for k in _target_keys(_identity(*a)) if k[0] != "raw"}
    return bool(canonical & {k for k in _target_keys(_identity(*b)) if k[0] != "raw"})


@pytest.mark.parametrize("pair", PAIRS, ids=[f"{a[1]}~{b[1]}" for a, b in PAIRS])
def test_R9_the_control_plane_and_the_worker_agree_on_one_identity(pair):
    history = _new()
    a, b = pair
    stored = normalize_target({"logical_identity": _identity(*a)}).logical_identity
    expected = _worker_same(a, b)
    assert history.same_identity(_identity(stored.type, stored.value), _identity(*b)) is expected
    assert history.same_identity(_identity(*b), _identity(stored.type, stored.value)) is expected


# -- R10: the limit -------------------------------------------------------------------------------

def test_R10_more_than_the_limit_is_refused_not_cut(engagement_id, registry, monkeypatch):
    history = _new()
    scope_id = _scope(registry, type="cidr", value=RANGE)
    with allowed(engagement_id, "network.scan"):
        _lure(engagement_id, scope_id, "ip", LURE)
        _lure(engagement_id, scope_id, "ip", OTHER)
        monkeypatch.setattr(history, "HISTORY_LIMIT", 1)
        outcome, key = _propose(engagement_id, scope_id, "ip", "10.82.0.93", STEP4)
    assert outcome.decision == "DENY", outcome
    assert tuple(outcome.deny_reasons) == (CODE,)
    assert _row(engagement_id, key) is None


# -- R11: the copy and its record -----------------------------------------------------------------

def test_R11_the_raised_discovery_is_the_oldest_lures_and_one_record_names_it(engagement_id,
                                                                            registry):
    _new()
    older = dict(LURE_DISCOVERY)
    newer = {"source": "web_content", "evidence_id": "EV-R38-LATER",
             "discovered_by_run_id": "RUN-R38-LATER", "introduced_by_untrusted": True}
    scope_id = _scope(registry, type="cidr", value=RANGE)
    with allowed(engagement_id, "network.scan"):
        first = _lure(engagement_id, scope_id, discovery=older)
        _lure(engagement_id, scope_id, discovery=newer)
        _outcome, key = _propose(engagement_id, scope_id, "ip", LURE, STEP4)
    row = _row(engagement_id, key)
    for field in ("source", "evidence_id", "discovered_by_run_id", "introduced_by_untrusted"):
        assert row["discovery"][field] == older[field], field
    assert set(row["discovery"]) == set(older)
    (record,) = _raised(engagement_id, row["proposal_id"])
    assert record["payload"]["source_proposal_id"] == first


# -- R12: an unreadable history -------------------------------------------------------------------

def test_R12_an_unreadable_history_refuses_the_proposal_and_writes_no_row(engagement_id, registry,
                                                                        monkeypatch):
    history = _new()
    monkeypatch.setattr(history, "HISTORY_SQL",
                        "SELECT no_such_column FROM action_proposals LIMIT :limit")
    scope_id = _scope(registry, type="cidr", value=RANGE)
    with allowed(engagement_id, "network.scan"):
        outcome, key = _propose(engagement_id, scope_id, "ip", LURE, STEP4)
    assert outcome.decision == "DENY", outcome
    assert tuple(outcome.deny_reasons) == (CODE,)
    assert outcome.failure == CODE
    assert _row(engagement_id, key) is None
    rejected = [e for e in _events(engagement_id, outcome.proposal_id)
                if e["event_type"] == "proposal.rejected"]
    assert [list(e["reasons"]) for e in rejected] == [[CODE]]
