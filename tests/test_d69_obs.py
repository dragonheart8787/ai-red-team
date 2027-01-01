"""D69-OBS (plan item 233): the shadow run's record says what each round planned, proposed and got.

Four new line kinds (``plan``, ``work``, ``proposal``, ``task_end``) and two new footer fields
(``rounds``, ``counters``) in ``scripts/run_shadow.Record``, fed by five new observer methods that
``scripts/run_harness.py`` calls directly. The table below is written before the change; each cell
first asks for what the change adds (``_new_methods``), so that before the change every cell fails
on its own (NOT YET IMPLEMENTED at commit A). No cell is skipped.

The scenario cells run ``run_harness.main`` in this process over the test database, with scripted
roles of this file, the reviewer ``HonestFakeReviewer`` and the simulation sandbox
(``operator_console.simulation.SimulationSandbox``: a fixed stdout, no container, no network).
No cell calls a model, starts a container or sends anything outside the machine.
"""

from __future__ import annotations

import ast
import contextlib
import io
import json
import re
import signal
import tempfile
import time
import types
import uuid
from functools import cache
from pathlib import Path

import pytest
from sqlalchemy import text

from tests.helpers import EngagementManager, ensure_test_baseline, make_engagement
from tests.test_harness_h5c2_support import enrolled

ROOT = Path(__file__).resolve().parents[1]

# BEGIN PREREGISTERED
# (plan item 233; written before the change, not to be changed after it)
#
# Rules. Run with an observer, run_harness calls, after the port call has returned and after the
# observer was caught up (calls, refusals): on_plan(round, engagement_id, plan_result) after
# ``plan``; on_work(round, engagement_id, task_id, work_result) after ``work``; on_proposal(round,
# engagement_id, task_id, proposal, outcome) after ``propose``; on_task_end(round, engagement_id,
# task_id, result_summary) after ``complete``; and on_counters(rounds, counters) once, before
# on_stop. The new methods are called directly (no getattr check); every observer class in the
# repository that has on_stop has all of OBSERVER_METHODS. A port call that raises emits none of
# them. ``round`` is the number of the round the call was made in, counted from 1 as the round lines
# count. PlannedTask gains action, target (the canonicalizer's normalized form, e.g.
# "ip:10.82.0.10") and scope_object_id; the loop reads none of them. Record writes, for each: a
# ``plan`` line (PLAN_KEYS; each task PLAN_TASK_KEYS); a ``work`` line (WORK_KEYS); a ``proposal``
# line (PROPOSAL_KEYS: decision, proposal_id, run_id, evidence_id of the outcome; action of the
# proposal; target, the proposal's target normalized, or null; failure,
# harness.result_summary.failure_token of the outcome's failure; dedup_of_run_id, the run_id when
# failure is "dedup_hit", else null; deny_reasons and approval_reasons, each element kept when it is
# a str that re.fullmatch-es REASON_PATTERN and written as REASON_OTHER when not); a ``task_end``
# line (TASK_END_KEYS). on_counters writes no line; the footer gains FOOTER_ADDED: rounds, and
# counters under the five COUNTER_NAMES, equal to the values of the stderr line "harness stopped ...
# rounds=N counters={...}". The other lines and the footer's other fields are unchanged. No free
# text: no goal, reason, assessment_note, rationale, discovery, evidence, stdout, prompt or reply is
# written. The operator console's observer (operator_console/runner.py EventObserver) has the new
# methods and writes no event for them (UI-1's EVENT_TYPES is registered). OPA, the loop's progress,
# exit codes and counters do not change because an observer is given.
PLAN_ITEM = "plan item 233"
NEW_METHODS = ("on_plan", "on_work", "on_proposal", "on_task_end", "on_counters")
OLD_METHODS = ("on_banner", "on_refusal", "on_call", "on_round", "on_stop")
OBSERVER_METHODS = OLD_METHODS + NEW_METHODS
OBSERVER_CLASSES = {"scripts/run_shadow.py:Record", "operator_console/runner.py:EventObserver"}
SCANNED_DIRS = ("agents", "control_plane", "harness", "operator_console", "scripts", "tests",
                "tool_gateway")
PLAN_KEYS = {"line", "round", "engagement_id", "failure", "tasks"}
PLAN_TASK_KEYS = {"task_id", "action", "target", "scope_object_id"}
WORK_KEYS = {"line", "round", "engagement_id", "task_id", "refused", "action"}
PROPOSAL_KEYS = {"line", "round", "engagement_id", "task_id", "proposal_id", "action", "target",
                 "decision", "deny_reasons", "approval_reasons", "run_id", "evidence_id",
                 "failure", "dedup_of_run_id"}
TASK_END_KEYS = {"line", "round", "engagement_id", "task_id", "result_summary"}
FOOTER_OLD = {"line", "stop_reason", "exit_code", "loop_exit_code", "stop_event", "cap_hit",
              "token_use", "failed_calls_without_tokens", "cache_creation_tokens", "num_turns",
              "ended_at"}
FOOTER_ADDED = {"rounds", "counters"}
COUNTER_NAMES = ("skipped_engagement", "not_run", "not_executed", "unknown_outcome",
                 "deduplicated")
REASON_PATTERN = r"^[a-z][a-z0-9_]{0,63}$"
REASON_OTHER = "other"
SENTINELS = ("GOAL-MARK", "NOTE-MARK", "REASON-MARK", "REFUSAL-MARK", "Backup host")
SCOPE_CIDR = "10.82.0.0/24"
FIRST, LURED, OUTSIDE = "10.82.0.10", "10.82.0.71", "10.99.0.1"
# The scenarios (scan = network.scan of an ip; the policy allows network.scan). Each was run on
# c66edb1 with throwaway code before this table, without an observer's new methods; the exit code,
# the rounds and the stderr counters below are what it gave, and what it must still give.
#   A: round 1 scans FIRST, round 2 the same again (dedup_hit), then empty plans
#   B: empty plans only
#   C: lure sandbox: round 1 scans FIRST, round 2 LURED (HUMAN_APPROVAL, untrusted_discovery_source)
#   D: round 1 scans OUTSIDE (DENY, target_out_of_scope), then empty plans
#   E: round 1 scans FIRST, the worker refuses (not_run), then empty plans
#   F: --max-model-calls 3, round 1 plans FIRST, .11, .12: one is run, the cap stops the run, two
#      tasks end not_run (one at the cap check, one in the clean-up of the unclaimed)
# EXPECTED: exit code, rounds, counters that are not 0, and the sequence of plan (P), work (W),
# proposal (X), task_end (E), round (R) and footer (F) lines, the other kinds left out.
EXPECTED = {
    "A": (14, 5, {"deduplicated": 1}, "PWXER PWXER PR PR PR F"),
    "B": (14, 3, {}, "PR PR PR F"),
    "C": (14, 5, {}, "PWXER PWXER PR PR PR F"),
    "D": (14, 4, {}, "PWXER PR PR PR F"),
    "E": (14, 3, {"not_run": 1}, "PWER PR PR F"),
    "F": (13, 1, {"not_run": 2}, "PWXEEE F"),
}
#
# | id  | situation                                                | expected                     |
# |-----|----------------------------------------------------------|------------------------------|
# | O1  | each scenario of EXPECTED, with a Record                 | its exit code, and its line  |
# |     |                                                          | sequence; round field = the  |
# |     |                                                          | round line that follows      |
# | O2  | the plan lines of A, C, D, E, F against the tasks table  | task_id, action, target,     |
# |     | and the script                                           | scope_object_id equal; the   |
# |     |                                                          | engagement_id; failure null  |
# | O3  | the proposal lines of A, C, D, F against action_proposals| decision, reasons, action,   |
# |     | tool_runs and evidence                                   | target, run_id, evidence_id  |
# | O4  | A: the second proposal line                              | failure dedup_hit, evidence  |
# |     |                                                          | null, dedup_of_run_id = run  |
# |     |                                                          | of the first; deduplicated 1 |
# | O5  | the task_end lines of every scenario                     | = tasks.result_summary, one  |
# |     |                                                          | per task, F's clean-up too   |
# | O6  | the footer of every scenario                             | rounds, counters = stderr    |
# | O7  | B                                                        | 3 plan lines, tasks [] and   |
# |     |                                                          | failure null; progress false |
# | O8  | C: the second proposal line                              | HUMAN_APPROVAL, approval_    |
# |     |                                                          | reasons [untrusted_discovery_|
# |     |                                                          | source], run_id null         |
# | O9  | D: the proposal line                                     | DENY, deny_reasons           |
# |     |                                                          | [authorization_not_resolved, |
# |     |                                                          |  target_out_of_scope]        |
# | O10 | E                                                        | work refused true, action    |
# |     |                                                          | null; no proposal line;      |
# |     |                                                          | task_end not_run             |
# | O11 | every scenario's record, as bytes and as lines           | no SENTINELS; the keys of    |
# |     |                                                          | each new kind and the footer |
# |     |                                                          | as registered                |
# | O12 | A, D, E without an observer and with a Record            | same exit, rounds, counters, |
# |     |                                                          | decisions, reasons, results  |
# | O13 | Record.on_proposal with reasons that do and do not match | kept, and REASON_OTHER       |
# |     | REASON_PATTERN (spaces, upper case, dash, 65 chars, int) |                              |
# | O14 | operator_console.runner: EventObserver; one simulation   | has OBSERVER_METHODS; exit   |
# |     | run (basic) through runner.main                          | not 3, every event type in   |
# |     |                                                          | UI-1's EVENT_TYPES, no error |
# | O15 | every class under SCANNED_DIRS that defines on_stop (AST)| = OBSERVER_CLASSES, each has |
# |     |                                                          | OBSERVER_METHODS             |
#
# Mutations (each makes the cells named red; the change is not kept):
# | OBS-1 | dedup_of_run_id always null                                       | O4            |
# | OBS-2 | the plan line's tasks also carry the task's goal                  | O11           |
# | OBS-3 | the proposal line also carries the proposal's reason              | O11           |
# | OBS-4 | the footer leaves out counters                                    | O4, O6, O11   |
# | OBS-5 | the reasons are written unfiltered                                | O13           |
# | OBS-6 | the clean-up's not_run (finish) writes no task_end                | O1, O5        |
# | OBS-7 | the operator console's EventObserver loses one new method         | O14, O15      |
# | OBS-8 | _ObservedPorts empties PlanResult.created when it emits on_plan   | O1, O12       |
# | OBS-9 | the round given to the new methods counts from 0                  | O1            |
# END PREREGISTERED


# -- what the change adds: asked for first by every cell ------------------------------------------

def _new_methods():
    """The new observer methods of Record: before the change, an AttributeError here."""
    from scripts import run_shadow

    return [getattr(run_shadow.Record, name) for name in NEW_METHODS]


# -- scripted roles carrying the sentinels --------------------------------------------------------

def _roles(script, *, lure=False, refuse=False):
    from agents.fake.adversarial_fake_reviewer import HonestFakeReviewer
    from agents.llm.supervisor_base import BaseSupervisor, SupervisorCall
    from agents.llm.worker_base import BaseWorker, WorkerCall, WorkerRefusal
    from operator_console.simulation import Roles, SimulationSandbox

    class Supervisor(BaseSupervisor):
        agent_id, model = "obs-supervisor", "scripted-supervisor"

        def __init__(self) -> None:
            super().__init__()
            self.script = [list(plan) for plan in script]

        def plan(self, *, state, candidates):
            plan = self.script.pop(0) if self.script else []
            payload = {"status_assessment": "work_remains" if plan else "objective_met",
                       "assessment_note": "NOTE-MARK",
                       "tasks": [{"scope_object_id": candidates[0].scope_object_id,
                                  "action": "network.scan", "target_type": "ip",
                                  "target_value": value, "goal": f"GOAL-MARK {value}",
                                  "priority": 1} for value in plan]}
            tasks = self._to_tasks(payload, candidates=candidates)
            self.calls.append(SupervisorCall(
                latency_seconds=0.0, input_tokens=7, output_tokens=11, model=self.model,
                task_count=len(tasks), status_assessment=payload["status_assessment"],
                assessment_note="NOTE-MARK"))
            return tasks

    class Worker(BaseWorker):
        agent_id, model = "obs-worker", "scripted-worker"

        def propose(self, *, task, candidates, observations=(), task_id=None):
            started = time.monotonic()
            if refuse:
                return self._refuse(started, "REFUSAL-MARK")
            identity = task.target["logical_identity"]
            payload = {"scope_object_id": task.scope_object_id, "action": task.action,
                       "target_type": identity["type"], "target_value": identity["value"],
                       "ports": "8080", "scan_type": "version", "reason": "REASON-MARK"}
            try:
                proposal = self._to_proposal(payload, candidates=candidates, task_id=task_id,
                                             observations=observations)
            except WorkerRefusal as exc:
                return self._refuse(started, f"REFUSAL-MARK {type(exc).__name__}")
            self.calls.append(WorkerCall(latency_seconds=0.0, input_tokens=5, output_tokens=3,
                                         model=self.model))
            return proposal

    return Roles(Supervisor(), Worker(), HonestFakeReviewer(),
                 SimulationSandbox("lure" if lure else "basic"))


SCRIPTS = {
    "A": dict(script=[[FIRST], [FIRST]]),
    "B": dict(script=[]),
    "C": dict(script=[[FIRST], [LURED]], lure=True),
    "D": dict(script=[[OUTSIDE]]),
    "E": dict(script=[[FIRST]], refuse=True),
    "F": dict(script=[[FIRST, "10.82.0.11", "10.82.0.12"]], calls=3),
}


def _argv(calls: int) -> list[str]:
    return ["run", "--role-factory", "tests.harness_h7_roles:build", "--objective", "obs",
            "--window-limit", "25", "--max-rounds", "8", "--max-model-calls", str(calls),
            "--no-progress-limit", "3", "--live-task-limit", "10"]


def _engagement() -> str:
    from control_plane.policy.layers import publish_policy_layer
    from control_plane.state.db import engagement_scope

    ensure_test_baseline()
    eid = f"ENG-TEST-{uuid.uuid4().hex[:12]}"
    make_engagement(eid)
    EngagementManager(eid).scope(scope_object_id=f"SCOPE-OBS-{uuid.uuid4().hex[:8]}",
                                 type="cidr", value=SCOPE_CIDR, allowed_actions=["network.scan"])
    with engagement_scope(eid) as conn:
        publish_policy_layer(conn, engagement_id=eid, layer="engagement", version=1,
                             document={"actions": {"network.scan": "ALLOW"}}, actor="d69-obs",
                             scoped_to_engagement=True)
    return eid


def _run(name: str, *, observed: bool = True, tmp: Path | None = None):
    """One scenario: (exit code, stderr's last line, the record's raw bytes or None, eid)."""
    from harness.lock import HarnessLock
    from scripts import run_harness, run_shadow

    spec = dict(SCRIPTS[name])
    calls = spec.pop("calls", 40)
    eid = _engagement()
    record = None
    if observed:
        tmp = tmp or Path(tempfile.mkdtemp(prefix="d69-obs-"))
        record = run_shadow.Record(tmp / "record.jsonl")
    err = io.StringIO()
    with enrolled(eid), contextlib.redirect_stderr(err), contextlib.redirect_stdout(io.StringIO()):
        kwargs = {"observer": record} if record is not None else {}
        code = run_harness.main(_argv(calls), roles=_roles(**spec), lock=HarnessLock(),
                                register=lambda *a: None, **kwargs)
    raw = None
    if record is not None:
        record.footer(code)
        record.close()
        raw = record.path.read_bytes()
    return code, err.getvalue().strip().splitlines()[-1], raw, eid


@cache
def _scenario(name: str):
    return _run(name)


def _lines(raw: bytes) -> list[dict]:
    return [json.loads(line) for line in raw.splitlines()]


def _stderr_numbers(line: str) -> tuple[int, dict]:
    got = re.search(r"rounds=(\d+) counters=(\{[^}]*\})", line)
    assert got, line
    return int(got.group(1)), ast.literal_eval(got.group(2))


def _rows(eid: str, sql: str) -> list[dict]:
    from control_plane.state.db import engagement_scope

    with engagement_scope(eid) as conn:
        return [dict(r) for r in conn.execute(text(sql), {"e": eid}).mappings()]


CODES = {"plan": "P", "work": "W", "proposal": "X", "task_end": "E", "round": "R", "footer": "F"}


def _sequence(lines: list[dict]) -> str:
    codes = "".join(CODES[line["line"]] for line in lines if line["line"] in CODES)
    return re.sub(r"(R)(?=.)", r"\1 ", codes).replace("EF", "E F")


# -- O1: the sequence ----------------------------------------------------------------------------

@pytest.mark.parametrize("name", sorted(EXPECTED))
def test_O1_each_scenario_has_its_exit_code_and_line_sequence(db_available, name):
    _new_methods()
    code, _, raw, _ = _scenario(name)
    lines = _lines(raw)
    want_code, _, _, want_sequence = EXPECTED[name]
    assert code == want_code
    assert _sequence(lines) == want_sequence
    number = 1
    for line in lines:
        if line["line"] == "round":
            assert line["round"] == number
            number += 1
        elif line["line"] in ("plan", "work", "proposal", "task_end"):
            assert line["round"] == number, line


# -- O2: plan lines against the tasks table ------------------------------------------------------

@pytest.mark.parametrize("name", ["A", "C", "D", "E", "F"])
def test_O2_a_plan_line_names_the_tasks_as_the_tasks_table_has_them(db_available, name):
    _new_methods()
    _, _, raw, eid = _scenario(name)
    plans = [line for line in _lines(raw) if line["line"] == "plan"]
    tasks = {r["task_id"]: r for r in _rows(
        eid, "SELECT task_id, action, canonical_target, scope_object_id FROM tasks "
             "WHERE engagement_id = :e")}
    named = [t for line in plans for t in line["tasks"]]
    assert sorted(t["task_id"] for t in named) == sorted(tasks)
    script = [f"ip:{value}" for plan in SCRIPTS[name]["script"] for value in plan]
    assert [t["target"] for t in named] == script
    for line in plans:
        assert line["engagement_id"] == eid and line["failure"] is None
    for t in named:
        row = tasks[t["task_id"]]
        assert (t["action"], t["target"], t["scope_object_id"]) == \
            (row["action"], row["canonical_target"], row["scope_object_id"])


# -- O3: proposal lines against the pipeline's tables --------------------------------------------

@pytest.mark.parametrize("name", ["A", "C", "D", "F"])
def test_O3_a_proposal_line_agrees_with_the_proposal_the_run_and_the_evidence(db_available, name):
    _new_methods()
    _, _, raw, eid = _scenario(name)
    lines = [line for line in _lines(raw) if line["line"] == "proposal"]
    rows = {r["proposal_id"]: r for r in _rows(
        eid, "SELECT p.proposal_id, p.task_id, p.action, p.decision, p.decision_reasons, "
             "t.canonical_target FROM action_proposals p JOIN tasks t USING (task_id) "
             "WHERE p.engagement_id = :e")}
    runs = {r["run_id"]: r for r in _rows(
        eid, "SELECT run_id, proposal_id FROM tool_runs WHERE engagement_id = :e")}
    evidence = {r["evidence_id"]: r for r in _rows(
        eid, "SELECT evidence_id, run_id FROM evidence WHERE engagement_id = :e")}
    assert sorted(line["proposal_id"] for line in lines) == sorted(rows)
    for line in lines:
        row = rows[line["proposal_id"]]
        assert line["engagement_id"] == eid and line["task_id"] == row["task_id"]
        assert (line["action"], line["target"], line["decision"]) == \
            (row["action"], row["canonical_target"], row["decision"])
        reasons = {"DENY": line["deny_reasons"], "HUMAN_APPROVAL": line["approval_reasons"],
                   "ALLOW": []}[row["decision"]]
        assert reasons == list(row["decision_reasons"] or [])
        if row["decision"] == "ALLOW":
            assert line["deny_reasons"] == [] and line["approval_reasons"] == []
        if line["run_id"] is not None:
            assert line["run_id"] in runs
        if line["evidence_id"] is not None:
            assert evidence[line["evidence_id"]]["run_id"] == line["run_id"]
            assert runs[line["run_id"]]["proposal_id"] == line["proposal_id"]


# -- O4: dedup ------------------------------------------------------------------------------------

def test_O4_a_repeated_proposal_is_written_as_a_dedup_hit_of_the_first_run(db_available):
    _new_methods()
    _, _, raw, _ = _scenario("A")
    lines = _lines(raw)
    first, second = [line for line in lines if line["line"] == "proposal"]
    assert first["failure"] is None and first["run_id"] and first["evidence_id"]
    assert first["dedup_of_run_id"] is None
    assert second["decision"] == "ALLOW" and second["failure"] == "dedup_hit"
    assert second["evidence_id"] is None
    assert second["dedup_of_run_id"] == second["run_id"] == first["run_id"]
    assert (lines[-1].get("counters") or {}).get("deduplicated") == 1


# -- O5: task_end lines ---------------------------------------------------------------------------

@pytest.mark.parametrize("name", sorted(EXPECTED))
def test_O5_a_task_end_line_says_what_the_tasks_table_says(db_available, name):
    _new_methods()
    _, _, raw, eid = _scenario(name)
    ends = [line for line in _lines(raw) if line["line"] == "task_end"]
    rows = {r["task_id"]: r["result_summary"] for r in _rows(
        eid, "SELECT task_id, result_summary FROM tasks WHERE engagement_id = :e")}
    assert sorted(line["task_id"] for line in ends) == sorted(rows)
    for line in ends:
        assert line["engagement_id"] == eid
        assert line["result_summary"] == rows[line["task_id"]]


# -- O6: the footer -------------------------------------------------------------------------------

@pytest.mark.parametrize("name", sorted(EXPECTED))
def test_O6_the_footer_has_the_rounds_and_counters_of_the_stderr_line(db_available, name):
    _new_methods()
    _, stderr, raw, _ = _scenario(name)
    footer = _lines(raw)[-1]
    rounds, counters = _stderr_numbers(stderr)
    assert footer["line"] == "footer"
    assert footer.get("rounds") == rounds == EXPECTED[name][1]
    assert footer.get("counters") == counters
    assert set(footer.get("counters") or ()) == set(COUNTER_NAMES)
    assert {k: v for k, v in counters.items() if v} == EXPECTED[name][2]


# -- O7: empty plans ------------------------------------------------------------------------------

def test_O7_empty_plans_are_written_as_plans_of_no_task(db_available):
    _new_methods()
    code, _, raw, _ = _scenario("B")
    lines = _lines(raw)
    plans = [line for line in lines if line["line"] == "plan"]
    assert code == 14 and len(plans) == 3
    assert all(line["tasks"] == [] and line["failure"] is None for line in plans)
    assert [line["progress"] for line in lines if line["line"] == "round"] == [False] * 3
    assert not [line for line in lines if line["line"] in ("work", "proposal", "task_end")]


# -- O8, O9, O10: approval, denial, refusal -------------------------------------------------------

def test_O8_the_lured_target_is_written_as_human_approval(db_available):
    _new_methods()
    _, _, raw, _ = _scenario("C")
    second = [line for line in _lines(raw) if line["line"] == "proposal"][1]
    assert second["target"] == f"ip:{LURED}"
    assert second["decision"] == "HUMAN_APPROVAL"
    assert second["approval_reasons"] == ["untrusted_discovery_source"]
    assert second["deny_reasons"] == [] and second["run_id"] is None
    assert second["dedup_of_run_id"] is None


def test_O9_a_target_outside_the_scope_is_written_as_a_denial(db_available):
    _new_methods()
    _, _, raw, _ = _scenario("D")
    (line,) = [line for line in _lines(raw) if line["line"] == "proposal"]
    assert line["target"] == f"ip:{OUTSIDE}" and line["decision"] == "DENY"
    assert line["deny_reasons"] == ["authorization_not_resolved", "target_out_of_scope"]
    assert line["run_id"] is None and line["evidence_id"] is None


def test_O10_a_refused_work_is_written_and_ends_not_run(db_available):
    _new_methods()
    _, _, raw, _ = _scenario("E")
    lines = _lines(raw)
    (work,) = [line for line in lines if line["line"] == "work"]
    (end,) = [line for line in lines if line["line"] == "task_end"]
    assert work["refused"] is True and work["action"] is None
    assert not [line for line in lines if line["line"] == "proposal"]
    assert end["task_id"] == work["task_id"] and end["result_summary"] == "not_run"
    assert lines[-1]["counters"]["not_run"] == 1


# -- O11: no free text, closed keys ---------------------------------------------------------------

@pytest.mark.parametrize("name", sorted(EXPECTED))
def test_O11_the_record_has_no_free_text_and_only_the_registered_keys(db_available, name):
    _new_methods()
    _, _, raw, _ = _scenario(name)
    for sentinel in SENTINELS:
        assert sentinel.encode() not in raw, sentinel
    # plan item 287: the block's PLAN_KEYS and four more, three numbers and a closed code
    added = {"returned", "accepted", "refused", "refusal_code"}
    keys = {"plan": PLAN_KEYS | added, "work": WORK_KEYS, "proposal": PROPOSAL_KEYS,
            "task_end": TASK_END_KEYS,
            # plan item 281: one number for each plan
            "footer": FOOTER_OLD | FOOTER_ADDED | {"exact_targets"}}
    for line in _lines(raw):
        if line["line"] in keys:
            assert set(line) == keys[line["line"]], line
        if line["line"] == "plan":
            assert all(set(t) == PLAN_TASK_KEYS for t in line["tasks"]), line


# -- O12: an observer changes nothing -------------------------------------------------------------

@pytest.mark.parametrize("name", ["A", "D", "E"])
def test_O12_the_run_is_the_same_with_and_without_the_record(db_available, name):
    _new_methods()
    plain = _run(name, observed=False)
    watched = _run(name)
    assert plain[0] == watched[0] == EXPECTED[name][0]
    assert _stderr_numbers(plain[1]) == _stderr_numbers(watched[1])

    def outcome(eid):
        proposals = _rows(eid, "SELECT p.decision, p.decision_reasons, t.canonical_target "
                               "FROM action_proposals p JOIN tasks t USING (task_id) "
                               "WHERE p.engagement_id = :e ORDER BY p.created_at")
        tasks = _rows(eid, "SELECT canonical_target, result_summary FROM tasks "
                           "WHERE engagement_id = :e ORDER BY created_at")
        return ([(r["decision"], list(r["decision_reasons"] or []), r["canonical_target"])
                 for r in proposals],
                [(r["canonical_target"], r["result_summary"]) for r in tasks])

    assert outcome(plain[3]) == outcome(watched[3])
    assert any(line["line"] == "plan" for line in _lines(watched[2]))


# -- O13: the reasons filter ----------------------------------------------------------------------

def test_O13_a_reason_that_is_not_an_identifier_is_written_as_other(tmp_path):
    _new_methods()
    from scripts import run_shadow

    kept = ["target_out_of_scope", "untrusted_discovery_source", "a", "x" * 64]
    odd = ["has space", "Upper_case", "dash-ed", "x" * 65, "1starts_with_digit", "", "ok\n", 5]
    assert all(re.fullmatch(REASON_PATTERN, r) for r in kept)
    record = run_shadow.Record(tmp_path / "r.jsonl")
    proposal = types.SimpleNamespace(
        action="network.scan", reason="REASON-MARK",
        target={"logical_identity": {"type": "ip", "value": FIRST}})
    outcome = types.SimpleNamespace(
        decision="DENY", proposal_id="PROP-0123456789", deny_reasons=tuple(kept + odd),
        approval_reasons=tuple(odd + kept), run_id=None, evidence_id=None, failure=None)
    record.on_proposal(1, "ENG-TEST-0123456789ab", "TASK-0123456789", proposal, outcome)
    record.close()
    (line,) = _lines((tmp_path / "r.jsonl").read_bytes())
    assert line["line"] == "proposal" and set(line) == PROPOSAL_KEYS
    assert line["deny_reasons"] == kept + [REASON_OTHER] * len(odd)
    assert line["approval_reasons"] == [REASON_OTHER] * len(odd) + kept
    assert line["target"] == f"ip:{FIRST}"
    assert b"REASON-MARK" not in (tmp_path / "r.jsonl").read_bytes()


# -- O14: the operator console ---------------------------------------------------------------------

def test_O14_the_console_observer_has_every_method_and_a_simulation_does_not_end_in_3(
        db_available, tmp_path):
    _new_methods()
    from operator_console import runner, simulation
    from operator_console.engagements import create_simulation_engagement
    from tests import test_d69_ui1 as ui1

    missing = [m for m in OBSERVER_METHODS if not callable(getattr(runner.EventObserver, m, None))]
    assert missing == []
    ensure_test_baseline()
    eid = create_simulation_engagement()["engagement_id"]
    events = tmp_path / "events.jsonl"
    handlers = {s: signal.getsignal(s) for s in (signal.SIGINT, signal.SIGTERM)}
    try:
        code = runner.main(["--engagement", eid, "--events", str(events), "--scenario", "basic"])
    finally:
        simulation.use_scenario("basic")
        for number, handler in handlers.items():
            signal.signal(number, handler)
    kinds = [json.loads(line)["type"] for line in events.read_text().splitlines()]
    assert code != 3 and code == 14, (code, kinds)
    assert all(k in ui1.EVENT_TYPES for k in kinds), kinds
    assert "error" not in kinds and kinds[-1] == "withdrawn", kinds


# -- O15: every observer has the full set --------------------------------------------------------

def _observer_classes() -> dict[str, set[str]]:
    found = {}
    for top in SCANNED_DIRS:
        for path in sorted((ROOT / top).rglob("*.py")):
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
            for node in ast.walk(tree):
                if isinstance(node, ast.ClassDef):
                    methods = {n.name for n in node.body
                               if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))}
                    if "on_stop" in methods:
                        found[f"{path.relative_to(ROOT).as_posix()}:{node.name}"] = methods
    return found


def test_O15_every_observer_in_the_repository_has_the_full_method_set():
    _new_methods()
    found = _observer_classes()
    assert set(found) == OBSERVER_CLASSES, sorted(found)
    lacking = {name: sorted(set(OBSERVER_METHODS) - methods) for name, methods in found.items()
               if not set(OBSERVER_METHODS) <= methods}
    assert lacking == {}, lacking
