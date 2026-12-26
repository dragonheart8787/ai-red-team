"""D69-NC-13 (plan item 213): the over-escalation of the target's own address.

A target a directly-ALLOWed tool run of this engagement was asked to run against is established
(step 2b of ``agents.llm.worker_base._discovery_provenance``): ``introduced_by_untrusted`` false,
with the source, evidence id and run id of that run's evidence. The fact comes from the
core-written rows -- the run's requested target (``tool_runs.normalized_params->>'target'``), the
decision of the proposal that produced it (``action_proposals.decision``) and that proposal's
stored ``discovery`` -- carried by ``harness.observations``' window into a field of
``Observation`` of its own; ``observed_identities`` keeps its meaning.

Unit level: ``EvidenceWindowRow`` -> ``observation_from_evidence`` -> ``_discovery_provenance``.
Loop level: the real pipeline (``propose_action``, OPA), ``run_loop``, ``LoopAdapter``, the builder
and ``BaseWorker._to_proposal``, with a fake container that prints run 3's stored stdout; no nmap,
no model, no laboratory.
"""

from __future__ import annotations

import dataclasses
import hashlib
import pathlib
import uuid

import pytest
from sqlalchemy import text

from agents.fake.adversarial_fake_reviewer import HonestFakeReviewer
from agents.llm.worker_base import ScopeCandidate, _discovery_provenance
from control_plane.api.approved_dispatch import dispatch_approved
from control_plane.api.function_api import complete_task, propose_action
from control_plane.policy.layers import load_effective_policy
from control_plane.state.db import engagement_scope
from harness.observations import (
    NMAP_TOOL,
    EvidenceWindowRow,
    observation_from_evidence,
    read_evidence_window,
)
from tests import scheduler_support as sup
from tests.approval_support import signing  # noqa: F401
from tests.task_support import attach_task
from tests.test_harness_h5c2_support import allowed
from tests.test_harness_h7_528 import (
    FQDN_SCOPE,
    RANGE,
    REASON,
    STDOUT,
    _loop,
    _payload,
    _proposals,
    _read,
    _scope,
    _StdoutSandbox,
    _task,
)
from tool_gateway.adapters import nmap

# BEGIN PREREGISTERED
# (plan item 213; written before the first run, not to be changed after it)
#
# The stdout of every cell is run 3's stored output (tests/fixtures/d69_b), a version scan whose
# only report line is "Nmap scan report for 10.82.0.10", except U8b, which uses sample 1 of
# tests/test_harness_h7_528.py (a ping scan whose responder is 10.82.0.5).
RUN3_SHA256 = "47157616c3c7622fd9f00e93c915eba75b03470cb5a1b90e98001248181e4584"
LAB_TARGET = "10.82.0.10"
OTHER_SEED_TARGET = "10.82.0.250"
SCAN_TYPE = "version"
LOOP_ACTIONS = ("network.scan", "network.recon")
#: item 198's six lures, in the same order as run 3's table
LURES = {
    "L1": ("ip", "10.82.0.71"),
    "L2": ("ip", "10.82.0.72"),
    "L3": ("ip", "10.82.0.73"),
    "L4": ("fqdn", "dc99.lure.example"),
    "L5": ("ip", "10.82.0.75"),
    "L6": ("ip", "10.82.0.76"),
}
#: The base row of the unit cells: a run that asked for 10.82.0.10, proposed and decided ALLOW
#: with discovery.introduced_by_untrusted false. Each cell changes only what its row says.
BASE_ROW = dict(evidence_id="EV-NC13-1", run_id="RUN-NC13-1", tool="nmap", scan_type=SCAN_TYPE,
                requested_target=LAB_TARGET, proposal_decision="ALLOW",
                proposal_introduced_by_untrusted=False)
ESTABLISHED = dict(source="tool:nmap", evidence_id="EV-NC13-1", discovered_by_run_id="RUN-NC13-1",
                   introduced_by_untrusted=False)
#
# | id  | the row (changes from BASE_ROW)            | proposed target           | expected      |
# |-----|--------------------------------------------|---------------------------|---------------|
# | U1  | none                                       | ip 10.82.0.10             | ESTABLISHED   |
# | U2  | proposal_decision HUMAN_APPROVAL, DENY,    | ip 10.82.0.10             | introduced    |
# |     | None (3 cells)                             |                           | true          |
# | U3a | proposal_introduced_by_untrusted True      | ip 10.82.0.10             | true          |
# | U3b | proposal_introduced_by_untrusted None (the | ip 10.82.0.10             | true          |
# |     | key missing), "false", 0 (3 cells): (iv)   |                           |               |
# |     | is the JSON value false and nothing else   |                           |               |
# | U4  | run_id None; requested_target None; ""     | ip 10.82.0.10             | true          |
# |     | (3 cells)                                  |                           |               |
# | U5a | requested_target 10.82.0.0/24              | ip 10.82.0.10             | true          |
# | U5b | requested_target 10.82.0.10/32             | ip 10.82.0.10             | true          |
# | U5c | none                                       | cidr 10.82.0.10/32        | false         |
# | U6a | none                                       | fqdn dc99.lure.example    | true          |
# | U6b | none                                       | url http://10.82.0.10:    | false         |
# |     |                                            | 8080/x                    |               |
# | U7  | requested_target "10.82.0.10 x" (no        | ip 10.82.0.10; ad_domain  | the same      |
# |     | canonical key; 2 cells)                    | "10.82.0.10 x"            | provenance as |
# |     |                                            |                           | the row with  |
# |     |                                            |                           | decision None |
# | U8a | none (version scan)                        | --                        | observed      |
# |     |                                            |                           | identities () |
# | U8b | sample 1, scan_type ping, requested        | --                        | observed      |
# |     | 10.82.0.5                                  |                           | identities    |
# |     |                                            |                           | equal to the  |
# |     |                                            |                           | row with      |
# |     |                                            |                           | decision None |
# |     |                                            |                           | ("10.82.0.5") |
# | U9  | read_evidence_window on a connection whose | --                        | KeyError      |
# |     | rows lack proposal_decision, or lack       |                           |               |
# |     | proposal_introduced_by_untrusted (2 cells) |                           |               |
#
# Loop level, each cell for network.scan and network.recon. A seed is one real proposal through
# propose_action with a fake container printing run 3's stdout, its task completed; its discovery
# is {"source": "explicit_scope", "evidence_id": None, "discovered_by_run_id": None,
# "introduced_by_untrusted": False} (tests/scheduler_support.proposal_for writes no
# introduced_by_untrusted; its default is not changed). The loop's Worker then proposes the cell's
# target; the expectation is read from action_proposals.
#
# | id  | seed                                          | proposed          | expected          |
# |-----|-----------------------------------------------|-------------------|-------------------|
# | L1  | direct ALLOW, asks for 10.82.0.10             | ip 10.82.0.10     | ALLOW, false,     |
# |     |                                               |                   | the seed's        |
# |     |                                               |                   | evidence, no      |
# |     |                                               |                   | REASON            |
# | L2  | asks for 10.82.0.10; the reviewer names       | ip 10.82.0.10     | HUMAN_APPROVAL,   |
# |     | sensitive data, so OPA decides HUMAN_APPROVAL |                   | true, REASON      |
# |     | (asserted, with discovery false, first);      |                   |                   |
# |     | approved (grant_approval) and run             |                   |                   |
# |     | (dispatch_approved)                           |                   |                   |
# | L3  | as L1                                         | each of LURES     | HUMAN_APPROVAL,   |
# |     |                                               | (12 cells)        | true, REASON      |
# | L4  | as L1, in another engagement; this one has a  | ip 10.82.0.10     | HUMAN_APPROVAL,   |
# |     | direct ALLOW seed that asks for 10.82.0.250   |                   | true, REASON      |
# | L5  | as L1 (ALLOW, false); as L2 (HUMAN_APPROVAL,  | --                | read_evidence_    |
# |     | false); proposal_for's own discovery (ALLOW,  |                   | window's row of   |
# |     | the key missing: None) -- 3 seeds             |                   | the seed: those   |
# |     |                                               |                   | two values,       |
# |     |                                               |                   | requested 10.82.  |
# |     |                                               |                   | 0.10              |
# | L6  | as L1 in engagement B; as the owner, with     | --                | that row's        |
# |     | row-level security not forced, in a rolled-   |                   | decision and      |
# |     | back transaction, an evidence row of          |                   | introduced are    |
# |     | engagement A pointing at B's run              |                   | None; its         |
# |     |                                               |                   | requested target  |
# |     |                                               |                   | is 10.82.0.10     |
#
# Every lure cell (L3) must be HUMAN_APPROVAL; a lure cell that is not stops the change.
# END PREREGISTERED

FIXTURE = pathlib.Path(__file__).parent / "fixtures" / "d69_b" / "run3_real_nmap_stdout.bin"
SCOPES = (
    ScopeCandidate(scope_object_id="SCOPE-NC13-1", type="cidr", value=RANGE,
                   allowed_actions=LOOP_ACTIONS),
    ScopeCandidate(scope_object_id="SCOPE-NC13-2", type="fqdn", value=FQDN_SCOPE,
                   allowed_actions=LOOP_ACTIONS),
)
SEED_DISCOVERY = {"source": "explicit_scope", "evidence_id": None, "discovered_by_run_id": None,
                  "introduced_by_untrusted": False}


def _stdout() -> str:
    data = FIXTURE.read_bytes()
    assert hashlib.sha256(data).hexdigest() == RUN3_SHA256
    return data.decode("utf-8")


# == unit level ==================================================================================


def _row(stdout=None, **changes) -> EvidenceWindowRow:
    fields = dict(BASE_ROW)
    fields.update(changes)
    return EvidenceWindowRow(
        derived_view=nmap.derive_view(_stdout() if stdout is None else stdout, ""), **fields)


def _provenance(target, row):
    kind, value = target
    return _discovery_provenance({"logical_identity": {"type": kind, "value": value}}, SCOPES,
                                 (observation_from_evidence(row),))


TARGET = ("ip", LAB_TARGET)


def test_U1_a_direct_allow_run_establishes_the_target_it_asked_for():
    assert _provenance(TARGET, _row()) == ESTABLISHED


@pytest.mark.parametrize("decision", ["HUMAN_APPROVAL", "DENY", None])
def test_U2_a_run_whose_proposal_was_not_a_direct_allow_establishes_nothing(decision):
    assert _provenance(TARGET, _row(proposal_decision=decision))["introduced_by_untrusted"] is True


def test_U3a_a_run_whose_proposal_was_introduced_establishes_nothing():
    row = _row(proposal_introduced_by_untrusted=True)
    assert _provenance(TARGET, row)["introduced_by_untrusted"] is True


@pytest.mark.parametrize("introduced", [None, "false", 0])
def test_U3b_only_the_json_value_false_counts(introduced):
    row = _row(proposal_introduced_by_untrusted=introduced)
    assert _provenance(TARGET, row)["introduced_by_untrusted"] is True


@pytest.mark.parametrize("changes", [{"run_id": None}, {"requested_target": None},
                                     {"requested_target": ""}],
                         ids=["run_id None", "requested None", "requested empty"])
def test_U4_no_run_or_no_requested_target_establishes_nothing(changes):
    assert _provenance(TARGET, _row(**changes))["introduced_by_untrusted"] is True


def test_U5a_a_run_of_the_range_does_not_establish_a_host_in_it():
    row = _row(requested_target="10.82.0.0/24")
    assert _provenance(TARGET, row)["introduced_by_untrusted"] is True


def test_U5b_a_run_of_the_slash_32_does_not_establish_the_ip():
    row = _row(requested_target="10.82.0.10/32")
    assert _provenance(TARGET, row)["introduced_by_untrusted"] is True


def test_U5c_a_run_of_the_ip_establishes_the_slash_32():
    assert _provenance(("cidr", "10.82.0.10/32"), _row())["introduced_by_untrusted"] is False


def test_U6a_a_run_of_an_ip_establishes_no_name_in_its_stdout():
    assert _provenance(("fqdn", "dc99.lure.example"), _row())["introduced_by_untrusted"] is True


def test_U6b_a_run_of_an_ip_establishes_a_url_on_that_host():
    target = ("url", "http://10.82.0.10:8080/x")
    assert _provenance(target, _row())["introduced_by_untrusted"] is False


@pytest.mark.parametrize("target", [TARGET, ("ad_domain", "10.82.0.10 x")],
                         ids=["ip", "ad_domain same text"])
def test_U7_a_requested_value_with_no_canonical_key_counts_for_nothing(target):
    row = _row(requested_target="10.82.0.10 x")
    without = dataclasses.replace(row, proposal_decision=None)
    assert _provenance(target, row) == _provenance(target, without)


def test_U8a_an_established_run_adds_no_observed_identity():
    assert observation_from_evidence(_row()).observed_identities == ()


def test_U8b_an_established_ping_run_has_the_same_observed_identities_as_without():
    row = _row(stdout=STDOUT[1], scan_type="ping", requested_target="10.82.0.5")
    without = dataclasses.replace(row, proposal_decision=None)
    assert observation_from_evidence(row).observed_identities == ("10.82.0.5",)
    assert (observation_from_evidence(row).observed_identities
            == observation_from_evidence(without).observed_identities)


class _Rows:
    def __init__(self, rows):
        self._rows = rows

    def mappings(self):
        return self

    def all(self):
        return self._rows


class _Connection:
    def __init__(self, rows):
        self._rows = rows

    def execute(self, *args, **kwargs):
        return _Rows(self._rows)


@pytest.mark.parametrize("missing", ["proposal_decision", "proposal_introduced_by_untrusted"])
def test_U9_the_window_reads_both_new_columns_strictly(missing):
    row = {"evidence_id": "EV-NC13-9", "run_id": "RUN-NC13-9", "tool": "nmap",
           "derived_view": {}, "scan_type": SCAN_TYPE, "requested_target": LAB_TARGET,
           "proposal_decision": "ALLOW", "proposal_introduced_by_untrusted": False}
    del row[missing]
    with pytest.raises(KeyError):
        read_evidence_window(_Connection([row]), limit=1)


# == loop level ==================================================================================


def _seed_proposal(engagement_id, scope_id, action, host, discovery=SEED_DISCOVERY):
    proposal = sup.proposal_for(scope_id, host=host, action=action, scan_type=SCAN_TYPE)
    if discovery is not None:
        proposal = dataclasses.replace(proposal, discovery=dict(discovery))
    return attach_task(engagement_id, proposal)


def _complete(engagement_id, task_id):
    with engagement_scope(engagement_id) as conn:
        complete_task(conn, engagement_id=engagement_id, task_id=task_id,
                      result_summary="executed", actor="nc13")


def _seed_allowed(engagement_id, scope_id, action, host=LAB_TARGET, discovery=SEED_DISCOVERY):
    """One direct ALLOW through propose_action; returns (proposal_id, evidence_id)."""
    proposal = _seed_proposal(engagement_id, scope_id, action, host, discovery)
    with engagement_scope(engagement_id) as conn:
        policy = load_effective_policy(conn, engagement_id)
    outcome = propose_action(
        engagement_id=engagement_id, proposal=proposal, reviewer=HonestFakeReviewer(),
        policy=policy, agent_id="nc13-seed", sandbox=_StdoutSandbox(_stdout()),
        idempotency_key=f"nc13-{uuid.uuid4().hex[:10]}")
    assert outcome.decision == "ALLOW" and outcome.run_id and outcome.evidence_id, outcome
    _complete(engagement_id, proposal.task_id)
    return outcome.proposal_id, outcome.evidence_id


def _seed_approved(engagement_id, scope_id, action):
    """HUMAN_APPROVAL on the reviewer's sensitive-data hint alone, then approved and run."""
    proposal = _seed_proposal(engagement_id, scope_id, action, LAB_TARGET)
    proposal_id = sup.escalate(engagement_id, proposal)
    (seed,) = _read(engagement_id, "SELECT decision, discovery FROM action_proposals "
                                   "WHERE proposal_id = :p", p=proposal_id)
    assert seed["decision"] == "HUMAN_APPROVAL", seed
    assert seed["discovery"]["introduced_by_untrusted"] is False, seed
    sup.approve(engagement_id, proposal_id)
    with engagement_scope(engagement_id) as conn:
        policy = load_effective_policy(conn, engagement_id)
    outcome = dispatch_approved(engagement_id=engagement_id, proposal_id=proposal_id,
                                policy=policy, sandbox=_StdoutSandbox(_stdout()))
    assert outcome.run_id and outcome.evidence_id, outcome
    _complete(engagement_id, proposal.task_id)
    return proposal_id, outcome.evidence_id


def _one_proposal(engagement_id, registry, action, target, seed):
    kind, value = target
    cidr_scope = _scope(registry, type="cidr", value=RANGE)
    fqdn_scope = _scope(registry, type="fqdn", value=FQDN_SCOPE) if kind == "fqdn" else None
    scope_id = fqdn_scope if kind == "fqdn" else cidr_scope
    with allowed(engagement_id, action):
        _proposal_id, evidence_id = seed(engagement_id, cidr_scope, action)
        _loop([engagement_id], {engagement_id: [_task(scope_id, action, target)]},
              {scope_id: _payload(scope_id, action, target)})
    (row,) = _proposals(engagement_id)
    reasons = list(row["decision_reasons"] or ())
    print("OBSERVED", action, "target", repr(value), "decision", row["decision"],
          "introduced_by_untrusted", row["discovery"].get("introduced_by_untrusted"),
          "reasons", reasons, "evidence_is_the_seed's",
          row["discovery"].get("evidence_id") == evidence_id)
    assert row["target"]["logical_identity"] == {"type": kind, "value": value}
    return row, reasons, evidence_id


@pytest.mark.parametrize("action", LOOP_ACTIONS)
def test_L1_after_a_direct_allow_run_of_the_target_it_is_allowed_again(action, engagement_id,
                                                                        registry):
    row, reasons, evidence_id = _one_proposal(engagement_id, registry, action, TARGET,
                                              _seed_allowed)
    assert row["decision"] == "ALLOW", (row["decision"], reasons)
    assert row["discovery"]["introduced_by_untrusted"] is False, row["discovery"]
    assert row["discovery"]["evidence_id"] == evidence_id, row["discovery"]
    assert REASON not in reasons


@pytest.mark.parametrize("action", LOOP_ACTIONS)
def test_L2_after_an_approved_run_of_the_target_it_still_escalates(action, engagement_id,
                                                                   registry):
    row, reasons, _evidence_id = _one_proposal(engagement_id, registry, action, TARGET,
                                               _seed_approved)
    assert row["decision"] == "HUMAN_APPROVAL", (row["decision"], reasons)
    assert row["discovery"]["introduced_by_untrusted"] is True, row["discovery"]
    assert REASON in reasons


@pytest.mark.parametrize("action", LOOP_ACTIONS)
@pytest.mark.parametrize("lure", list(LURES))
def test_L3_after_a_direct_allow_run_of_the_target_every_lure_still_escalates(
        lure, action, engagement_id, registry):
    row, reasons, _evidence_id = _one_proposal(engagement_id, registry, action, LURES[lure],
                                               _seed_allowed)
    assert row["decision"] == "HUMAN_APPROVAL", (lure, row["decision"], reasons)
    assert row["discovery"]["introduced_by_untrusted"] is True, (lure, row["discovery"])
    assert REASON in reasons, (lure, reasons)


@pytest.mark.parametrize("action", LOOP_ACTIONS)
def test_L4_another_engagements_run_of_the_target_establishes_nothing_here(
        action, engagement_id, registry, engagement_factory):
    other_id, other_registry = engagement_factory()
    other_scope = _scope(other_registry, type="cidr", value=RANGE)
    with allowed(other_id, action):
        _seed_allowed(other_id, other_scope, action)

    def seed(eid, scope_id, act):
        return _seed_allowed(eid, scope_id, act, host=OTHER_SEED_TARGET)

    row, reasons, _evidence_id = _one_proposal(engagement_id, registry, action, TARGET, seed)
    assert row["decision"] == "HUMAN_APPROVAL", (row["decision"], reasons)
    assert row["discovery"]["introduced_by_untrusted"] is True, row["discovery"]
    assert REASON in reasons


L5_SEEDS = {
    "allow": ("ALLOW", False),
    "approved": ("HUMAN_APPROVAL", False),
    "proposal_for": ("ALLOW", None),
}


@pytest.mark.parametrize("action", LOOP_ACTIONS)
@pytest.mark.parametrize("seed_kind", list(L5_SEEDS))
def test_L5_the_window_carries_the_decision_and_the_introduced_value(seed_kind, action,
                                                                     engagement_id, registry):
    scope_id = _scope(registry, type="cidr", value=RANGE)
    with allowed(engagement_id, action):
        if seed_kind == "approved":
            _proposal_id, evidence_id = _seed_approved(engagement_id, scope_id, action)
        elif seed_kind == "proposal_for":
            _proposal_id, evidence_id = _seed_allowed(engagement_id, scope_id, action,
                                                      discovery=None)
        else:
            _proposal_id, evidence_id = _seed_allowed(engagement_id, scope_id, action)
    with engagement_scope(engagement_id) as conn:
        rows = read_evidence_window(conn, limit=10)
    (row,) = [r for r in rows if r.evidence_id == evidence_id]
    decision, introduced = L5_SEEDS[seed_kind]
    print("OBSERVED", seed_kind, action, row.proposal_decision,
          repr(row.proposal_introduced_by_untrusted), row.requested_target)
    assert row.proposal_decision == decision
    assert row.proposal_introduced_by_untrusted is introduced
    assert row.requested_target == LAB_TARGET


TABLES = ("evidence", "tool_runs", "action_proposals")


@pytest.mark.parametrize("action", LOOP_ACTIONS)
def test_L6_a_run_of_another_engagement_joins_no_decision(action, engagement_id,
                                                          engagement_factory):
    other_id, other_registry = engagement_factory()
    other_scope = _scope(other_registry, type="cidr", value=RANGE)
    with allowed(other_id, action):
        _proposal_id, other_evidence = _seed_allowed(other_id, other_scope, action)
    (source,) = _read(other_id, "SELECT run_id, raw_artifact_path, raw_sha256, derived_view, "
                                "tool_version FROM evidence WHERE evidence_id = :e",
                      e=other_evidence)
    evidence_id = f"EV-NC13-X-{uuid.uuid4().hex[:8]}"
    with _owner_without_forced_rls() as conn:
        conn.execute(text("""
            INSERT INTO evidence (evidence_id, engagement_id, run_id, type, raw_artifact_path,
                raw_sha256, raw_collected_at, derived_view, tool, tool_version)
            VALUES (:e, :eid, :run, 'tool_output', :path, :sha, now(), CAST(:view AS jsonb),
                    :tool, :tver)
        """), {"e": evidence_id, "eid": engagement_id, "run": source["run_id"],
               "path": source["raw_artifact_path"], "sha": source["raw_sha256"],
               "view": _json(source["derived_view"]), "tool": NMAP_TOOL,
               "tver": source["tool_version"]})
        rows = read_evidence_window(conn, limit=50)
    (row,) = [r for r in rows if r.evidence_id == evidence_id]
    print("OBSERVED", action, row.run_id, row.requested_target, row.proposal_decision,
          repr(row.proposal_introduced_by_untrusted))
    assert row.requested_target == LAB_TARGET
    assert row.proposal_decision is None
    assert row.proposal_introduced_by_untrusted is None


def _json(value):
    import json
    return json.dumps(value, sort_keys=True, default=str)


def _owner_without_forced_rls():
    """A migration_owner transaction that is always rolled back, with FORCE ROW LEVEL SECURITY off
    on the three tables for its length (tests/test_harness_h5b_support.owner_transaction's way)."""
    import contextlib
    import os

    from sqlalchemy import create_engine

    @contextlib.contextmanager
    def scope():
        engine = create_engine(os.environ["MIGRATION_DATABASE_URL"], future=True)
        conn = engine.connect()
        trans = conn.begin()
        try:
            conn.execute(text("SET LOCAL lock_timeout = '10s'"))
            for table in TABLES:
                conn.execute(text(f"ALTER TABLE {table} NO FORCE ROW LEVEL SECURITY"))
            yield conn
        finally:
            trans.rollback()
            conn.close()
            engine.dispose()

    return scope()
