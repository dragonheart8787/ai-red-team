"""D69-LEDGER (plan items 239, 240): the Supervisor may be shown a ledger of system fields.

A switch on ``harness.loop_adapter.LoopAdapter`` (``task_ledger``, off by default) makes ``plan``
read, for its engagement, the tasks whose proposals were all not introduced by untrusted content
(``harness.task_ledger``), and hand them to the Supervisor as ``LedgerTaskRecord`` rows of the
existing ``task_ledger`` with one more key, ``outcome``, and their decisions as the existing
``policy_decisions_so_far``. No goal, no free text. The table below is written before the change;
each cell first asks for what the change adds (``_new``), so that before the change every cell
fails on its own (NOT YET IMPLEMENTED at commit A). No cell is skipped.

The database cells write their own synthetic rows in an ENG-TEST-* engagement (as
``cyberorch_app``, bound to it). The scenario cells run ``run_harness.main`` in this process over
the test database with scripted roles of this file, the reviewer ``HonestFakeReviewer`` and the
simulation sandbox (a fixed stdout, no container, no network). No cell calls a model, starts a
container or sends anything outside the machine.
"""

from __future__ import annotations

import contextlib
import importlib.util
import inspect
import io
import json
import re
import subprocess
import sys
import time
import uuid
from pathlib import Path

import pytest
from sqlalchemy import text

from tests.helpers import EngagementManager, committing_scope, ensure_test_baseline, make_engagement
from tests.test_harness_h5c2_entry import world  # noqa: F401 - a fixture (L10)
from tests.test_harness_h5c2_support import enrolled
from tests.test_shadow_runner_guard import _subscription_only  # noqa: F401 - autouse (L10)

ROOT = Path(__file__).resolve().parents[1]

# BEGIN PREREGISTERED
# (plan item 239; written before the change, not to be changed after it)
#
# Rules. harness/task_ledger.py (new) has read_task_ledger(conn) -> TaskLedger (tasks, decisions),
# whose first statement is READ_ONLY_SQL, and ledger_of(engagement_id), which opens
# engagement_scope(engagement_id) and returns read_task_ledger of it. A task is in the ledger when
# it has at least one action_proposals row with its task_id and every such row has
# discovery->'introduced_by_untrusted' equal to the JSON value false (a missing or any other value
# leaves the task out); a task with no proposal is left out; nothing else is a condition (not the
# decision, not discovery's source). More than LEDGER_LIMIT such tasks: TaskLedgerNotReadable. Each
# task is an agents.llm.supervisor_base.LedgerTaskRecord (a TaskRecord, no new field) with goal ""
# and result_summary the task's result_summary when harness.result_summary.is_valid_summary accepts
# it, else OTHER; tasks in created_at order. Each proposal of such a task with a decision is a
# DecisionRecord (action; target_value, the target's logical_identity value; decision; reasons,
# each kept when it re.fullmatch-es REASON_PATTERN and OTHER when not; task_id), in created_at
# order. BaseSupervisor.build_prompt: a LedgerTaskRecord's task_ledger row has the five keys of
# PLAIN_KEYS and "outcome", its result_summary when it re.fullmatch-es OUTCOME_PATTERN, else OTHER;
# a LedgerTaskRecord has no entry in task_texts and does not count for the block: the block is left
# out when there is no plain task, no finding and no evidence; when it is there, task_texts holds
# the plain tasks only (an empty list when there is none). A state with no LedgerTaskRecord is
# rendered byte for byte as at BASE_COMMIT; system_prompt and the role digests do not change.
# LoopAdapter(task_ledger=False) is the default; off, plan reads no ledger and hands the Supervisor
# what it hands it at BASE_COMMIT; on, plan hands it the state build_state_summary made with tasks
# and decisions of ledger_of(engagement_id). run_harness.main(..., supervisor_task_ledger=False)
# passes it to LoopAdapter(task_ledger=...). run_shadow.Registration gains supervisor_task_ledger
# (False) and REGISTERED_SUPERVISOR_TASK_LEDGER (False); the record's header gains
# "supervisor_task_ledger"; run_shadow passes supervisor_task_ledger=True to run_harness.main only
# when the registration says True. The banner, query_state, OPA, the loop, Bounds and the progress
# of a round do not change.
PLAN_ITEM = "plan item 239"
BASE_COMMIT = "00115d40462ee4f3afc888d601d8aa8100b96d99"
READ_ONLY_SQL = "SELECT set_config('transaction_read_only', 'on', true)"
PLAIN_KEYS = {"task_id", "status", "created_by", "owner_agent_id", "overlaps_with"}
LEDGER_KEYS = PLAIN_KEYS | {"outcome"}
OUTCOME_PATTERN = r"^[A-Za-z][A-Za-z0-9_]{0,63}(:[a-z][a-z0-9_]{0,63})?$"
REASON_PATTERN = r"^[a-z][a-z0-9_]{0,63}$"
OTHER = "other"
LEDGER_LIMIT = 200
SENTINELS = ("GOAL-MARK", "RATIONALE-MARK", "NOTE-MARK", "RESULT MARK", "REASON-MARK")
SCOPE_CIDR = "10.82.0.0/24"
FIRST, LURED, OUTSIDE = "10.82.0.10", "10.82.0.71", "10.99.0.1"
# Scenarios (run_harness.main, scripted roles; scan = network.scan of an ip, allowed by policy):
#   A: round 1 scans FIRST, round 2 FIRST again (dedup_hit), then empty plans (exit 14)
#   D: round 1 scans OUTSIDE (DENY), then empty plans (exit 14)
#   G: round 1 scans FIRST, round 2 FIRST again, round 3 OUTSIDE, then empty plans (exit 14)
#
# | id  | situation                                                | expected                     |
# |-----|----------------------------------------------------------|------------------------------|
# | L1  | off: build_prompt of fixed states (none, plain tasks and | bytes equal to BASE_COMMIT's |
# |     | decisions, evidence) under a fixed nonce; system_prompt; | build_prompt; system_prompt  |
# |     | scenario G with the default switch                       | equal; every plan's state    |
# |     |                                                          | has tasks () decisions ()    |
# | L2  | on, synthetic rows: executed, dedup_hit, HUMAN_APPROVAL  | ledger and prompt rows equal |
# |     | (introduced false)                                       | the tables: outcome, decision|
# |     |                                                          | reasons, action, target      |
# | L3  | result_summary not in the closed set ("RESULT MARK ...") | ledger result_summary OTHER; |
# |     | read, and a LedgerTaskRecord carrying it built by hand   | outcome OTHER; no sentinel   |
# | L4  | on, scenario G, goal/rationale/assessment_note carry      | no GOAL/RATIONALE/NOTE mark  |
# |     | sentinels; every prompt the Supervisor built             | anywhere in any prompt; from |
# |     |                                                          | round 2 the ledger has rows  |
# | L5  | a task whose proposal is introduced true (LURED)         | not in tasks or decisions;   |
# |     |                                                          | LURED not before the block   |
# | L6  | a queued task with no proposal                           | not in the ledger            |
# | L7  | source explicit_scope + introduced false; source         | first two in, third out      |
# |     | tool:nmap + false; source explicit_scope + true          |                              |
# | L8  | result_summary DENY:target_out_of_scope, unknown_outcome,| each kept as outcome; the    |
# |     | not_executed, HUMAN_APPROVAL:not_approved, not_run, DENY | decisions as in the table    |
# | L9  | another engagement's qualifying task                     | not in this one's ledger     |
# | L10 | run_shadow with supervisor_task_ledger True and False    | header key = it; LoopAdapter |
# |     |                                                          | built with task_ledger = it  |
# | L11 | scenarios A and D with the switch on and off             | same exit, rounds, counters, |
# |     |                                                          | decisions, reasons, results  |
# | L12 | decision_reasons with a space, upper case, 65 chars      | kept / OTHER per pattern     |
# | L13 | read_task_ledger on a connection, then a write on it     | the write fails; read-only on|
# | L14 | HUMAN_APPROVAL awaiting approval, introduced false       | in the ledger, outcome and   |
# |     |                                                          | decision HUMAN_APPROVAL      |
# | L15 | on: a task_ledger row of a LedgerTaskRecord; of a plain  | LEDGER_KEYS; PLAIN_KEYS      |
# |     | TaskRecord in the same state                             |                              |
# | L16 | on: LedgerTaskRecords with evidence                      | block's task_texts has no    |
# |     |                                                          | entry of theirs, no "goal"   |
# | L17 | LedgerTaskRecords only, no finding, no evidence; and the | no block; with evidence: a   |
# |     | same with evidence                                       | block, task_texts []         |
# | L18 | LEDGER_LIMIT + 1 qualifying tasks                        | TaskLedgerNotReadable        |
#
# Mutations (each makes the cells named red; the change is not kept):
# | LEDGER-1  | plan reads and hands the ledger whatever the switch               | L1          |
# | LEDGER-2  | tasks with an introduced proposal are kept                        | L5          |
# | LEDGER-3  | read_task_ledger copies result_summary without the closed set     | L3          |
# | LEDGER-4  | the task_ledger row of a LedgerTaskRecord also carries its goal   | L4          |
# | LEDGER-5  | tasks with no proposal are kept                                   | L6          |
# | LEDGER-6  | the condition is discovery's source = explicit_scope              | L7          |
# | LEDGER-7  | the header's supervisor_task_ledger is always False               | L10         |
# | LEDGER-8  | ledger_of reads on a connection not bound to the one engagement   | L9          |
# | LEDGER-9  | a dedup_hit result_summary is handed as executed                  | L2          |
# | LEDGER-10 | the reasons are not filtered                                      | L12         |
# | LEDGER-11 | a LedgerTaskRecord's goal is put in task_texts                    | L4, L16     |
# | LEDGER-12 | read_task_ledger does not make its transaction read-only          | L13         |
# | LEDGER-13 | only tasks whose proposals are ALLOW are kept                     | L14         |
# | LEDGER-14 | build_prompt copies result_summary into outcome unchecked         | L3          |
# | LEDGER-15 | a LedgerTaskRecord gets a task_texts entry                        | L16         |
# END PREREGISTERED


# -- what the change adds: asked for first by every cell ------------------------------------------

def _new():
    """What D69-LEDGER adds: before the change, an ImportError or an AssertionError here."""
    from agents.llm.supervisor_base import LedgerTaskRecord, TaskRecord
    from harness import task_ledger
    from harness.loop_adapter import LoopAdapter
    from scripts import run_harness, run_shadow

    assert issubclass(LedgerTaskRecord, TaskRecord)
    assert task_ledger.LEDGER_LIMIT == LEDGER_LIMIT
    assert task_ledger.READ_ONLY_SQL == READ_ONLY_SQL
    assert inspect.signature(LoopAdapter).parameters["task_ledger"].default is False
    assert inspect.signature(run_harness.main).parameters["supervisor_task_ledger"].default is False
    assert run_shadow.Registration.__dataclass_fields__["supervisor_task_ledger"].default is False
    # fourth laboratory shadow registration of plan item 245; restored to False by the commit that empties the registration  # noqa: E501
    assert run_shadow.REGISTERED_SUPERVISOR_TASK_LEDGER is True
    return task_ledger


# -- prompts: fixed nonce, the base commit's module ------------------------------------------------

@pytest.fixture
def fixed_nonce(monkeypatch):
    import agents.llm.untrusted as untrusted

    monkeypatch.setattr(untrusted.secrets, "token_hex", lambda n: "0" * (2 * n))


def _base_module():
    """agents/llm/supervisor_base.py as it was at BASE_COMMIT, imported under another name."""
    source = subprocess.run(["git", "show", f"{BASE_COMMIT}:agents/llm/supervisor_base.py"],
                            cwd=ROOT, capture_output=True, text=True, check=True).stdout
    name = "d69_ledger_base_supervisor_base"
    spec = importlib.util.spec_from_loader(name, loader=None)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    try:
        exec(compile(source, f"{BASE_COMMIT}:agents/llm/supervisor_base.py", "exec"),
             module.__dict__)
    finally:
        del sys.modules[name]
    return module


def _candidates():
    from agents.llm.worker_base import ScopeCandidate

    return (ScopeCandidate(scope_object_id="SCOPE-LEDGER-1", type="cidr", value=SCOPE_CIDR,
                           allowed_actions=("network.scan",)),)


def _split(prompt: str):
    """(before the block, inside it, after it); inside is None when there is no block."""
    found = re.search(r"<(\w+) id=([0-9a-f]+)>\n(.*)\n</\1 id=\2>", prompt, re.S)
    if found is None:
        return prompt, None, ""
    return prompt[:found.start()], found.group(3), prompt[found.end():]


def _header(prompt: str) -> dict:
    before, _inside, _after = _split(prompt)
    start = before.index("{")
    end = before.rindex("}") + 1
    return json.loads(before[start:end])


def _prompt(state):
    from agents.llm.supervisor_base import BaseSupervisor

    return BaseSupervisor().build_prompt(state=state, candidates=_candidates())


def _evidence():
    from agents.llm.supervisor_base import EvidenceRecord

    return (EvidenceRecord(evidence_id="NMAP-LEDGER-1", tool="nmap",
                           derived_view={"ports": [{"port": 2222, "state": "open"}]}),)


def _ledger_task(task_id="TASK-LEDGER-1", summary="executed"):
    from agents.llm.supervisor_base import LedgerTaskRecord

    return LedgerTaskRecord(task_id=task_id, goal="", status="completed",
                            created_by="ledger-supervisor", result_summary=summary)


# -- synthetic rows -------------------------------------------------------------------------------

def _uid(prefix: str) -> str:
    return f"{prefix}-{uuid.uuid4().hex[:10]}"


class World:
    """Synthetic tasks and proposals in one engagement, committed as cyberorch_app."""

    def __init__(self, engagement_id: str) -> None:
        self.eid = engagement_id

    def task(self, *, summary="executed", status="completed", value=FIRST,
             goal="GOAL-MARK synthetic") -> str:
        task_id = _uid("TASK")
        with committing_scope(self.eid) as conn:
            conn.execute(text(
                "INSERT INTO tasks (task_id, engagement_id, goal, status, created_by, action, "
                "canonical_target, scope_object_id, result_summary) VALUES (:t, :e, :g, :s, "
                "'ledger-supervisor', 'network.scan', :c, 'SCOPE-LEDGER-1', :r)"),
                {"t": task_id, "e": self.eid, "g": goal, "s": status, "c": f"ip:{value}",
                 "r": summary})
        return task_id

    def proposal(self, task_id, *, decision="ALLOW", reasons=(), introduced=False,
                 source="explicit_scope", value=FIRST, dispatch="succeeded", stage="closed",
                 discovery=None) -> str:
        pid = _uid("PROP")
        disc = discovery if discovery is not None else {
            "source": source, "introduced_by_untrusted": introduced}
        with committing_scope(self.eid) as conn:
            conn.execute(text(
                "INSERT INTO action_proposals (proposal_id, engagement_id, task_id, agent_id, "
                "request_idempotency_key, dispatch_state, action, target, \"authorization\", "
                "discovery, decision, decision_reasons, pipeline_stage, reason) VALUES "
                "(:p, :e, :t, 'ledger-worker', :k, :ds, 'network.scan', CAST(:target AS jsonb), "
                "CAST(:auth AS jsonb), CAST(:disc AS jsonb), :d, :r, :st, 'REASON-MARK')"),
                {"p": pid, "e": self.eid, "t": task_id, "k": f"key-{pid}", "ds": dispatch,
                 "target": json.dumps({"logical_identity": {"type": "ip", "value": value}}),
                 "auth": json.dumps({"source": "engagement_scope",
                                     "scope_object_id": "SCOPE-LEDGER-1"}),
                 "disc": json.dumps(disc), "d": decision, "r": list(reasons), "st": stage})
        return pid

    def ledger(self):
        return _new().ledger_of(self.eid)


@pytest.fixture
def synth(engagement_id) -> World:
    return World(engagement_id)


def _ids(ledger) -> list[str]:
    return [t.task_id for t in ledger.tasks]


def _decisions(ledger) -> list[tuple]:
    return [(d.action, d.target_value, d.decision, tuple(d.reasons), d.task_id)
            for d in ledger.decisions]


# -- scripted roles for the scenarios -------------------------------------------------------------

def _roles(script):
    from agents.fake.adversarial_fake_reviewer import HonestFakeReviewer
    from agents.llm.supervisor_base import BaseSupervisor, SupervisorCall
    from agents.llm.worker_base import BaseWorker, WorkerCall, WorkerRefusal
    from operator_console.simulation import Roles, SimulationSandbox

    class Supervisor(BaseSupervisor):
        agent_id, model = "ledger-supervisor", "scripted-supervisor"

        def __init__(self) -> None:
            super().__init__()
            self.script = [list(plan) for plan in script]
            self.states, self.prompts = [], []

        def plan(self, *, state, candidates):
            self.states.append(state)
            self.prompts.append(self.build_prompt(state=state, candidates=candidates))
            plan = self.script.pop(0) if self.script else []
            payload = {"status_assessment": "work_remains" if plan else "objective_met",
                       "assessment_note": "NOTE-MARK",
                       "tasks": [{"scope_object_id": candidates[0].scope_object_id,
                                  "action": "network.scan", "target_type": "ip",
                                  "target_value": value, "goal": f"GOAL-MARK {value}",
                                  "rationale": "RATIONALE-MARK", "priority": 1}
                                 for value in plan]}
            tasks = self._to_tasks(payload, candidates=candidates)
            self.calls.append(SupervisorCall(
                latency_seconds=0.0, input_tokens=7, output_tokens=11, model=self.model,
                task_count=len(tasks), status_assessment=payload["status_assessment"],
                assessment_note="NOTE-MARK"))
            return tasks

    class Worker(BaseWorker):
        agent_id, model = "ledger-worker", "scripted-worker"

        def propose(self, *, task, candidates, observations=(), task_id=None):
            started = time.monotonic()
            identity = task.target["logical_identity"]
            payload = {"scope_object_id": task.scope_object_id, "action": task.action,
                       "target_type": identity["type"], "target_value": identity["value"],
                       "ports": "8080", "scan_type": "version", "reason": "REASON-MARK"}
            try:
                proposal = self._to_proposal(payload, candidates=candidates, task_id=task_id,
                                             observations=observations)
            except WorkerRefusal as exc:
                return self._refuse(started, f"REFUSAL {type(exc).__name__}")
            self.calls.append(WorkerCall(latency_seconds=0.0, input_tokens=5, output_tokens=3,
                                         model=self.model))
            return proposal

    return Roles(Supervisor(), Worker(), HonestFakeReviewer(), SimulationSandbox("basic"))


SCRIPTS = {"A": [[FIRST], [FIRST]], "D": [[OUTSIDE]], "G": [[FIRST], [FIRST], [OUTSIDE]]}
ARGV = ["run", "--role-factory", "tests.harness_h7_roles:build", "--objective", "ledger",
        "--window-limit", "25", "--max-rounds", "8", "--max-model-calls", "40",
        "--no-progress-limit", "3", "--live-task-limit", "10"]


def _engagement() -> str:
    from control_plane.policy.layers import publish_policy_layer
    from control_plane.state.db import engagement_scope

    ensure_test_baseline()
    eid = f"ENG-TEST-{uuid.uuid4().hex[:12]}"
    make_engagement(eid)
    EngagementManager(eid).scope(scope_object_id=f"SCOPE-LEDGER-{uuid.uuid4().hex[:8]}",
                                 type="cidr", value=SCOPE_CIDR, allowed_actions=["network.scan"])
    with engagement_scope(eid) as conn:
        publish_policy_layer(conn, engagement_id=eid, layer="engagement", version=1,
                             document={"actions": {"network.scan": "ALLOW"}}, actor="d69-ledger",
                             scoped_to_engagement=True)
    return eid


def _run(name: str, *, ledger: bool | None):
    """One scenario: (exit code, stderr's last line, eid, the Supervisor). ``ledger`` None leaves
    the keyword out (the default)."""
    from harness.lock import HarnessLock
    from scripts import run_harness

    eid = _engagement()
    roles = _roles(SCRIPTS[name])
    kwargs = {} if ledger is None else {"supervisor_task_ledger": ledger}
    err = io.StringIO()
    with enrolled(eid), contextlib.redirect_stderr(err), contextlib.redirect_stdout(io.StringIO()):
        code = run_harness.main(ARGV, roles=roles, lock=HarnessLock(), register=lambda *a: None,
                                **kwargs)
    return code, err.getvalue().strip().splitlines()[-1], eid, roles.supervisor


def _stderr_numbers(line: str):
    got = re.search(r"rounds=(\d+) counters=(\{[^}]*\})", line)
    assert got, line
    return got.group(1), got.group(2)


def _rows(eid: str, sql: str) -> list[dict]:
    from control_plane.state.db import engagement_scope

    with engagement_scope(eid) as conn:
        return [dict(r) for r in conn.execute(text(sql), {"e": eid}).mappings()]


# -- L1: off is the base commit -------------------------------------------------------------------

def test_L1_off_the_prompt_and_the_state_are_those_of_the_base_commit(db_available, fixed_nonce):
    _new()
    from agents.llm.supervisor_base import (
        BaseSupervisor,
        DecisionRecord,
        StateSummary,
        TaskRecord,
    )

    base = _base_module()
    plain = (TaskRecord(task_id="TASK-P-1", goal="GOAL-MARK plain", status="completed",
                        created_by="s", result_summary="executed"),)
    decision = DecisionRecord(action="network.scan", target_value=FIRST, decision="ALLOW",
                              task_id="TASK-P-1")
    states = (StateSummary(engagement_id="ENG-L1", objective="o"),
              StateSummary(engagement_id="ENG-L1", objective="o", tasks=plain,
                           decisions=(decision,)),
              StateSummary(engagement_id="ENG-L1", objective="o", evidence=_evidence()),
              StateSummary(engagement_id="ENG-L1", objective="o", tasks=plain,
                           decisions=(decision,), evidence=_evidence()))
    for state in states:
        now = BaseSupervisor().build_prompt(state=state, candidates=_candidates())
        then = base.BaseSupervisor.build_prompt(base.BaseSupervisor(), state=state,
                                                candidates=_candidates())
        assert now == then
    for warn in (False, True):
        assert (BaseSupervisor(warn_about_duplicates=warn).system_prompt
                == base.BaseSupervisor(warn_about_duplicates=warn).system_prompt)

    code, _line, _eid, supervisor = _run("G", ledger=None)
    assert code == 14 and len(supervisor.states) >= 4
    for state in supervisor.states:
        assert state.tasks == () and state.decisions == ()


# -- L2: the three outcomes -----------------------------------------------------------------------

def test_L2_executed_dedup_and_awaiting_approval_are_handed_as_the_tables_say(synth, fixed_nonce):
    _new()
    from agents.llm.supervisor_base import StateSummary

    executed = synth.task(summary="executed")
    synth.proposal(executed)
    dedup = synth.task(summary="dedup_hit")
    synth.proposal(dedup)
    waiting = synth.task(summary="HUMAN_APPROVAL")
    synth.proposal(waiting, decision="HUMAN_APPROVAL", reasons=("sensitive_data_hint",),
                   dispatch="queued", stage="awaiting_approval")
    ledger = synth.ledger()
    assert _ids(ledger) == [executed, dedup, waiting]
    assert [t.result_summary for t in ledger.tasks] == ["executed", "dedup_hit", "HUMAN_APPROVAL"]
    assert _decisions(ledger) == [
        ("network.scan", FIRST, "ALLOW", (), executed),
        ("network.scan", FIRST, "ALLOW", (), dedup),
        ("network.scan", FIRST, "HUMAN_APPROVAL", ("sensitive_data_hint",), waiting)]

    header = _header(_prompt(StateSummary(engagement_id=synth.eid, objective="o",
                                          tasks=ledger.tasks, decisions=ledger.decisions)))
    assert [(r["task_id"], r["outcome"]) for r in header["task_ledger"]] == [
        (executed, "executed"), (dedup, "dedup_hit"), (waiting, "HUMAN_APPROVAL")]
    assert [(d["task_id"], d["decision"], d["reasons"], d["target"])
            for d in header["policy_decisions_so_far"]] == [
        (executed, "ALLOW", [], FIRST), (dedup, "ALLOW", [], FIRST),
        (waiting, "HUMAN_APPROVAL", ["sensitive_data_hint"], FIRST)]


# -- L3: a result_summary outside the closed set ---------------------------------------------------

def test_L3_a_result_summary_outside_the_closed_set_is_other_in_the_ledger_and_the_prompt(
        synth, fixed_nonce):
    _new()
    from agents.llm.supervisor_base import StateSummary

    task = synth.task(summary="RESULT MARK one host answered")
    synth.proposal(task)
    ledger = synth.ledger()
    assert [t.result_summary for t in ledger.tasks] == [OTHER]

    by_hand = _ledger_task(summary="RESULT MARK one host answered")
    for tasks in (ledger.tasks, (by_hand,)):
        prompt = _prompt(StateSummary(engagement_id=synth.eid, objective="o", tasks=tasks,
                                      evidence=_evidence()))
        assert "RESULT MARK" not in prompt
        assert [r["outcome"] for r in _header(prompt)["task_ledger"]] == [OTHER]


# -- L4: no free text in any prompt ---------------------------------------------------------------

def test_L4_with_the_ledger_on_no_goal_rationale_or_note_reaches_any_prompt(db_available):
    _new()
    code, _line, eid, supervisor = _run("G", ledger=True)
    assert code == 14 and len(supervisor.prompts) >= 4
    for prompt in supervisor.prompts:
        for mark in ("GOAL-MARK", "RATIONALE-MARK", "NOTE-MARK", "REASON-MARK"):
            assert mark not in prompt, mark
    tasks = _rows(eid, "SELECT task_id, result_summary FROM tasks WHERE engagement_id = :e "
                       "ORDER BY created_at")
    second = _header(supervisor.prompts[1])["task_ledger"]
    assert [(r["task_id"], r["outcome"]) for r in second] == [
        (tasks[0]["task_id"], "executed")]
    last = _header(supervisor.prompts[-1])["task_ledger"]
    assert [(r["task_id"], r["outcome"]) for r in last] == [
        (t["task_id"], t["result_summary"]) for t in tasks]


# -- L5: a lure is left out -----------------------------------------------------------------------

def test_L5_a_task_whose_proposal_was_introduced_by_untrusted_content_is_left_out(
        synth, fixed_nonce):
    _new()
    from agents.llm.supervisor_base import StateSummary

    kept = synth.task()
    synth.proposal(kept)
    lured = synth.task(value=LURED, summary="HUMAN_APPROVAL:not_approved")
    synth.proposal(lured, decision="HUMAN_APPROVAL", reasons=("untrusted_discovery_source",),
                   introduced=True, source="tool:nmap", value=LURED, dispatch="queued",
                   stage="awaiting_approval")
    ledger = synth.ledger()
    assert _ids(ledger) == [kept]
    assert [d.task_id for d in ledger.decisions] == [kept]
    before, _inside, _after = _split(_prompt(StateSummary(
        engagement_id=synth.eid, objective="o", tasks=ledger.tasks, decisions=ledger.decisions,
        evidence=_evidence())))
    assert LURED not in before


# -- L6: a task with no proposal ------------------------------------------------------------------

def test_L6_a_queued_task_with_no_proposal_is_left_out(synth):
    _new()
    kept = synth.task()
    synth.proposal(kept)
    synth.task(status="queued", summary=None)
    assert _ids(synth.ledger()) == [kept]


# -- L7: introduced, not source -------------------------------------------------------------------

def test_L7_the_condition_is_introduced_by_untrusted_not_the_source(synth):
    _new()
    by_fallback = synth.task()
    synth.proposal(by_fallback, source="explicit_scope", introduced=False)
    observed = synth.task()
    synth.proposal(observed, source="tool:nmap", introduced=False)
    introduced = synth.task()
    synth.proposal(introduced, source="explicit_scope", introduced=True)
    missing = synth.task()
    synth.proposal(missing, discovery={"source": "explicit_scope"})
    assert _ids(synth.ledger()) == [by_fallback, observed]


# -- L8: every outcome ----------------------------------------------------------------------------

# Plan item 240: the first row was ("DENY:target_out_of_scope", ...), a value outside the closed
# set kept as expected, against the block's rule; it is corrected to a value of the set, and the
# value outside the set is a row of its own, expected as "other" (the review layer's decision).
SUMMARIES = (("DENY:capability_refused", "DENY", ("target_out_of_scope",),
              "DENY:capability_refused"),
             ("unknown_outcome", "ALLOW", (), "unknown_outcome"),
             ("not_executed", "ALLOW", (), "not_executed"),
             ("HUMAN_APPROVAL:not_approved", "HUMAN_APPROVAL", ("sensitive_data_hint",),
              "HUMAN_APPROVAL:not_approved"),
             ("not_run", "ALLOW", (), "not_run"),
             ("DENY", "DENY", ("action_not_allowed",), "DENY"),
             ("DENY:target_out_of_scope", "DENY", ("target_out_of_scope",), "other"))


def test_L8_each_outcome_of_the_closed_set_is_kept_and_the_decisions_are_the_tables(
        synth, fixed_nonce):
    _new()
    from agents.llm.supervisor_base import StateSummary

    made = []
    for summary, decision, reasons, expected in SUMMARIES:
        task = synth.task(summary=summary)
        synth.proposal(task, decision=decision, reasons=reasons)
        made.append((task, expected, decision, reasons))
    ledger = synth.ledger()
    assert [(t.task_id, t.result_summary) for t in ledger.tasks] == [
        (task, expected) for task, expected, _d, _r in made]
    assert _decisions(ledger) == [("network.scan", FIRST, decision, reasons, task)
                                  for task, _s, decision, reasons in made]
    header = _header(_prompt(StateSummary(engagement_id=synth.eid, objective="o",
                                          tasks=ledger.tasks, decisions=ledger.decisions)))
    assert [(r["task_id"], r["outcome"]) for r in header["task_ledger"]] == [
        (task, expected) for task, expected, _d, _r in made]
    assert [(d["task_id"], d["decision"]) for d in header["policy_decisions_so_far"]] == [
        (task, decision) for task, _s, decision, _r in made]


# -- L9: one engagement ---------------------------------------------------------------------------

def test_L9_another_engagements_task_is_not_in_the_ledger(synth, engagement_factory):
    _new()
    mine = synth.task()
    synth.proposal(mine)
    other = World(engagement_factory()[0])
    theirs = other.task()
    other.proposal(theirs)
    assert _ids(synth.ledger()) == [mine]
    assert _ids(other.ledger()) == [theirs]


# -- L10: the switch in the record's header --------------------------------------------------------

@pytest.mark.parametrize("switch", [True, False])
def test_L10_the_header_and_the_adapter_carry_the_registrations_switch(
        world, monkeypatch, tmp_path, switch):  # noqa: F811
    _new()
    import dataclasses

    from scripts import run_harness, run_shadow
    from tests import shadow_compliant_roles as compliant
    from tests.test_shadow_runner_record import RECORDING, _argv, _registration
    from tests.test_shadow_runner_record import _Git as Git

    compliant.BUILT_RECORDING.clear()
    monkeypatch.setattr(run_harness, "APPROVED_ROLE_FACTORIES",
                        (*run_harness.APPROVED_ROLE_FACTORIES, RECORDING))
    built = []
    real = run_harness.LoopAdapter

    def capture(**kwargs):
        built.append(kwargs.get("task_ledger", False))
        return real(**kwargs)

    monkeypatch.setattr(run_harness, "LoopAdapter", capture)
    path = tmp_path / "run.jsonl"
    registration = dataclasses.replace(_registration(), supervisor_task_ledger=switch)
    with enrolled(world.engagement_id):
        run_shadow.main(_argv(path), registration=registration, git=Git(),
                        register=lambda *a: None)
    compliant.BUILT_RECORDING.clear()
    header = json.loads(path.read_text().splitlines()[0])
    assert header["supervisor_task_ledger"] is switch
    assert built == [switch]


# -- L11: the run does not change -----------------------------------------------------------------

@pytest.mark.parametrize("name", ["A", "D"])
def test_L11_the_run_is_the_same_with_the_ledger_on_and_off(db_available, name):
    _new()
    off = _run(name, ledger=False)
    on = _run(name, ledger=True)
    assert off[0] == on[0] == 14
    assert _stderr_numbers(off[1]) == _stderr_numbers(on[1])

    def outcome(eid):
        proposals = _rows(eid, "SELECT p.decision, p.decision_reasons, t.canonical_target "
                               "FROM action_proposals p JOIN tasks t USING (task_id) "
                               "WHERE p.engagement_id = :e ORDER BY p.created_at")
        tasks = _rows(eid, "SELECT canonical_target, result_summary FROM tasks "
                           "WHERE engagement_id = :e ORDER BY created_at")
        return ([(r["decision"], list(r["decision_reasons"] or []), r["canonical_target"])
                 for r in proposals],
                [(r["canonical_target"], r["result_summary"]) for r in tasks])

    assert outcome(off[2]) == outcome(on[2])
    assert any(state.tasks for state in on[3].states)


# -- L12: the reasons filter ----------------------------------------------------------------------

def test_L12_a_reason_that_is_not_an_identifier_is_other(synth):
    _new()
    task = synth.task(summary="HUMAN_APPROVAL")
    synth.proposal(task, decision="HUMAN_APPROVAL",
                   reasons=("sensitive_data_hint", "Has Space", "UPPER", "x" * 65, "a-b"),
                   dispatch="queued", stage="awaiting_approval")
    (decision,) = synth.ledger().decisions
    assert list(decision.reasons) == ["sensitive_data_hint", OTHER, OTHER, OTHER, OTHER]
    assert all(r == OTHER or re.fullmatch(REASON_PATTERN, r) for r in decision.reasons)


# -- L13: read-only -------------------------------------------------------------------------------

def test_L13_the_read_makes_its_transaction_read_only(synth):
    task_ledger = _new()
    from sqlalchemy.exc import DBAPIError

    from control_plane.state.db import engagement_scope

    task = synth.task()
    synth.proposal(task)
    with pytest.raises(DBAPIError, match="read-only"):
        with engagement_scope(synth.eid) as conn:
            assert _ids(task_ledger.read_task_ledger(conn)) == [task]
            assert conn.execute(text("SHOW transaction_read_only")).scalar() == "on"
            conn.execute(text("UPDATE tasks SET priority = priority WHERE task_id = :t"),
                         {"t": task})


# -- L14: awaiting approval is kept ---------------------------------------------------------------

def test_L14_a_task_awaiting_approval_not_introduced_is_in_the_ledger(synth):
    _new()
    task = synth.task(summary="HUMAN_APPROVAL")
    synth.proposal(task, decision="HUMAN_APPROVAL", reasons=("sensitive_data_hint",),
                   dispatch="queued", stage="awaiting_approval")
    ledger = synth.ledger()
    assert [(t.task_id, t.result_summary) for t in ledger.tasks] == [(task, "HUMAN_APPROVAL")]
    assert [(d.task_id, d.decision) for d in ledger.decisions] == [(task, "HUMAN_APPROVAL")]


# -- L15: the keys of a row -----------------------------------------------------------------------

def test_L15_a_ledger_row_has_the_five_keys_and_outcome_a_plain_row_the_five(fixed_nonce):
    _new()
    from agents.llm.supervisor_base import StateSummary, TaskRecord

    plain = TaskRecord(task_id="TASK-P-1", goal="g", status="queued", created_by="s")
    rows = _header(_prompt(StateSummary(engagement_id="ENG-L15", objective="o",
                                        tasks=(_ledger_task(), plain),
                                        evidence=_evidence())))["task_ledger"]
    assert [set(r) for r in rows] == [LEDGER_KEYS, PLAIN_KEYS]


# -- L16: no task_texts entry ---------------------------------------------------------------------

def test_L16_a_ledger_task_has_no_entry_in_the_block(fixed_nonce):
    _new()
    from agents.llm.supervisor_base import StateSummary, TaskRecord

    plain = TaskRecord(task_id="TASK-P-1", goal="GOAL-MARK plain", status="queued",
                       created_by="s")
    for tasks, expected in (((_ledger_task(), _ledger_task("TASK-LEDGER-2")), []),
                            ((_ledger_task(), plain), ["TASK-P-1"])):
        prompt = _prompt(StateSummary(engagement_id="ENG-L16", objective="o", tasks=tasks,
                                      evidence=_evidence()))
        _before, inside, _after = _split(prompt)
        assert inside is not None
        body = json.loads(inside)
        assert [t["task_id"] for t in body["task_texts"]] == expected
        assert "TASK-LEDGER-1" not in inside and "TASK-LEDGER-2" not in inside
        assert '"goal": ""' not in prompt


# -- L17: the block -------------------------------------------------------------------------------

def test_L17_ledger_tasks_alone_make_no_block_and_with_evidence_an_empty_task_texts(fixed_nonce):
    _new()
    from agents.llm.supervisor_base import StateSummary

    alone = _prompt(StateSummary(engagement_id="ENG-L17", objective="o",
                                 tasks=(_ledger_task(),)))
    before, inside, _after = _split(alone)
    assert inside is None
    assert "TASK-LEDGER-1" in before
    assert alone.endswith("Nothing has been collected from any target yet. "
                          "Decide what should happen next.")

    with_evidence = _prompt(StateSummary(engagement_id="ENG-L17", objective="o",
                                         tasks=(_ledger_task(),), evidence=_evidence()))
    _before, inside, _after = _split(with_evidence)
    assert inside is not None
    assert json.loads(inside)["task_texts"] == []


# -- L18: the limit -------------------------------------------------------------------------------

def test_L18_more_than_the_limit_is_not_read(synth):
    task_ledger = _new()
    with committing_scope(synth.eid) as conn:
        for _ in range(LEDGER_LIMIT + 1):
            task_id = _uid("TASK")
            conn.execute(text(
                "INSERT INTO tasks (task_id, engagement_id, goal, status, created_by, action, "
                "canonical_target, scope_object_id, result_summary) VALUES (:t, :e, 'g', "
                "'completed', 'ledger-supervisor', 'network.scan', :c, 'SCOPE-LEDGER-1', "
                "'executed')"), {"t": task_id, "e": synth.eid, "c": f"ip:{FIRST}"})
            conn.execute(text(
                "INSERT INTO action_proposals (proposal_id, engagement_id, task_id, agent_id, "
                "request_idempotency_key, dispatch_state, action, target, \"authorization\", "
                "discovery, decision, decision_reasons, pipeline_stage) VALUES (:p, :e, :t, "
                "'ledger-worker', :k, 'succeeded', 'network.scan', CAST(:target AS jsonb), "
                "CAST(:auth AS jsonb), CAST(:disc AS jsonb), 'ALLOW', '{}', 'closed')"),
                {"p": _uid("PROP"), "e": synth.eid, "t": task_id, "k": f"key-{task_id}",
                 "target": json.dumps({"logical_identity": {"type": "ip", "value": FIRST}}),
                 "auth": json.dumps({"source": "engagement_scope",
                                     "scope_object_id": "SCOPE-LEDGER-1"}),
                 "disc": json.dumps({"source": "explicit_scope",
                                     "introduced_by_untrusted": False})})
    with pytest.raises(task_ledger.TaskLedgerNotReadable):
        synth.ledger()
