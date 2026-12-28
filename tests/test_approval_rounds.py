"""D69-APPROVE, group 3B: what an approval came to is shown to the agent, and an observation has two
parts (plan item 305).

``docs/D69_APPROVE_STAGE1_DESIGN.md``, sections 9 to 11 and tables G, K, L, and what was left of E
and I. No model is called, no container is started and no host is scanned: the rows are the test's
own, in test engagements, and what runs is a stand-in for the sandbox. The keys are made for the
session or for one cell and go with it.
"""

from __future__ import annotations

import dataclasses
import importlib
import json
import re
import subprocess
import uuid
from types import SimpleNamespace

import pytest
from sqlalchemy import text

from agents.llm import supervisor_base
from scripts import run_shadow
from tests import approval_support as sup
from tests import test_run_approved as step_cells
from tests import test_shadow5_rules as t5
from tests import test_shadow_registration_check as check_cells
from tests.helpers import committing_scope
from tests.test_approval_signed import _rows as _select
from tests.test_d69_disclose import ADVICE
from tests.test_harness_h5c2_entry import world  # noqa: F401 - a fixture (K8)
from tests.test_harness_h5c2_support import enrolled
from tests.test_shadow_runner_guard import _subscription_only  # noqa: F401 - autouse (K8, L4)

stage, _git = step_cells.stage, check_cells._git
nc9 = check_cells.nc9
SECOND = "obs1b.jsonl"

# BEGIN PREREGISTERED
# Fixed before the change. Each cell asks for what the change adds first (_new) and fails before it
# with that; K1 and K9 compare with what is there without the switch.
#
# K, the ledger (section 9). "shown" is the outcome of the task's row.
# | id  | input                                              | expected                           |
# |-----|----------------------------------------------------|------------------------------------|
# | K1  | the switch off, with what a person decided in the  | outcome HUMAN_APPROVAL; no         |
# |     | database                                           | task_ledger_outcomes in the header |
# | K2  | one proposal in each state of SHOWN                | shown as SHOWN has it; the task's  |
# |     |                                                    | own result_summary is not touched  |
# | K3  | the prompt with the switch on and off              | the header differs by the one key; |
# |     |                                                    | the three digests are equal        |
# | K4  | every value the ledger can show, by its closed     | exactly one text says what it is;  |
# |     | sets; every text                                   | every text is of some value; each  |
# |     |                                                    | state of the design has its own    |
# | K5  | each text                                          | ASCII; no word of ADVICE           |
# | K6  | the codes copied into the ledger                   | equal to the ones they are copied  |
# |     |                                                    | from                               |
# | K7  | LoopAdapter with False, True, with_approvals, and  | the ledger asked for so; the flag  |
# |     | with other values                                  | in the state only with approvals;  |
# |     |                                                    | ValueError for the others          |
# | K8  | the registration's switch on and off, through      | header key only when on; what the  |
# |     | run_shadow                                         | adapter is given; the switch alone |
# |     |                                                    | (without the ledger) not_registered|
# | K9  | what the policy allowed or refused, asked with     | the same rows as without           |
# |     | approvals                                          |                                    |
# | K10 | two proposals of one task                          | the last decided one counts        |
# | K11 | a whole step: approved, denied, undecided, the same| executed, denied_by_person,        |
# |     | again                                              | awaiting_approval, dedup_hit       |
#
# L, two parts (sections 10 and 11).
# | L1  | REGISTERED_CONTINUATIONS of each wrong shape       | not_registered                     |
# | L2  | the engagement of a first and a second part        | the first part's, for both         |
# | L3  | the execution record: none; not finished; of       | execution_record_missing; none     |
# |     | another engagement or commit; finished; the last of| for a first part; git_unavailable  |
# |     | two; git not there                                 | when git cannot be asked           |
# | L4  | a second part through run_shadow, without and with | refused before the lock; goes on,  |
# |     | the record                                         | the header says what it continues  |
# | L5  | the enrolment withdrawn and registered again       | the step runs                      |
# | L6  | the record of --without-document                   | the second part may start          |
#
# M, the two registrations (section 11, and the check asked for in the task).
# | M1  | the same values in both                            | nothing                            |
# | M2  | each value of DIFFERENT changed                    | registrations_differ               |
# | M3  | no approvals registered and no second part         | nothing, whatever the values       |
# | M4  | the step with a registration that differs          | registrations_differ, nothing      |
# |     |                                                    | consumed                           |
#
# R, the reading.
# | R1  | the engagement's rows after each part              | the step's runs, the second part's |
# |     |                                                    | rows, nothing in both              |
# | R2  | rows of the first part that the second's do not    | refused                            |
# |     | have                                               |                                    |
# | R3  | records that are not a first part and the one that | refused                            |
# |     | continues it                                       |                                    |
# | R4  | an observation in two parts                        | one observation; two parts, each   |
# |     |                                                    | with its own numbers; the step     |
# |     |                                                    | apart; an earlier result is not    |
# |     |                                                    | new evidence                       |
# | R5  | --first-rows or --executed missing or of another   | refused                            |
# | R6  | the check after a second part                      | 0; 2 when it is not registered     |
#
# C, the check of the registration with an owner.
# | C1  | by=owner; another word                             | an owner's step; step_problem      |
# | C2  | what the last command printed                      | the lines and the signature; None  |
# |     |                                                    | when it does not end so            |
# | C3  | a small registration with approvals, one approved, | the owner's words, signed with the |
# |     | one denied, one left                               | check's key and verified; the      |
# |     |                                                    | registrations name the new commit; |
# |     |                                                    | the key is gone                    |
# | C4  | the owner's step fails                             | step_failed; the key is gone       |
# | C5  | the check's roles for approvals                    | the first proposal low, then high; |
# |     |                                                    | nothing is planned after an earlier|
# |     |                                                    | part, and what was shown is kept   |
#
# S, the switches of a registration (dry_run, smoke, shadow, supervisor_task_ledger,
# ledger_approvals), each with "off", "False", "", 0, 1 and None.
# | S1  | registration_problems, on a registration that is   | not_registered with the constant's |
# |     | whole and on one with nothing in it                | name, and nothing else is said     |
# | S2  | all five at once                                   | all five are named                 |
# | S3  | each with "off", through run_shadow and through    | the same refusal, exit 10, no      |
# |     | run_approved                                       | record                             |
# | S4  | True and False                                     | what was said before: a kind       |
# |     |                                                    | without its factory, a switch      |
# |     |                                                    | without the ledger; nothing        |
#
# Mutations are in scripts/mutations_approval_rounds.py (commit B); item 306 lists them with the
# cells that must turn red.
SHOWN = {
    # state: (stage, detail, more, shown)
    "waits": ("awaiting_approval", None, "", "awaiting_approval"),
    "approved": ("approved", "APPR", "approval", "approved_not_run"),
    "approved, over": ("approved", "APPR", "approval over", "approval_expired"),
    "approved, taken back": ("approved", "APPR", "approval revoked", "approval_revoked"),
    "a capability": ("capability_issued", None, "approval", "approved_not_run"),
    "dispatching": ("dispatching", None, "approval run",
                    "dispatch_in_progress_or_unknown_outcome"),
    "ran": ("recorded", "succeeded", "approval run evidence", "executed"),
    "ran, the proxy answered": ("recorded", "succeeded", "approval run evidence proxy",
                                "egress_proxy_bad_request"),
    "ran, no result": ("recorded", "unknown_outcome", "approval run", "unknown_outcome"),
    "an earlier result": ("closed", "dedup_hit:RUN-1", "approval", "dedup_hit"),
    "denied, unsigned": ("closed", "approval_denied", "", "denied_unsigned"),
    "denied, signed": ("closed", "approval_denied", "document", "denied_by_person"),
    "closed, over": ("closed", "approval_expired", "approval", "approval_expired"),
    "closed, taken back": ("closed", "approval_revoked", "approval", "approval_revoked"),
    "the broker: over": ("closed", "capability_refused:approval_expired", "approval",
                         "approval_expired"),
    "the broker: more": ("closed", "capability_refused:scope_changed,approval_revoked", "approval",
                         "approval_revoked"),
    "the broker: other": ("closed", "capability_refused:policy_version_changed", "approval",
                          "capability_refused"),
    "not the same": ("closed", "approval_revalidation_failed:target_changed", "approval",
                     "approval_revalidation_failed"),
    "killed": ("closed", "engagement_killed", "approval", "engagement_killed"),
    "a stage by hand": ("closed", "not_decided_allow", "", "not_decided_allow"),
    "not a code": ("closed", "A MODEL WROTE THIS", "", "other"),
}
DIFFERENT = {
    "commit": {"commit": "0" * 40}, "record": {"first_record": "records/other.jsonl"},
    "record directory": {"first_record": "elsewhere/obs1a.jsonl"},
    "server": {"dns_server": "10.92.0.4"},
    "dns network": {"dns_network_allowlist": ("10.1.0.0/29",)},
    "tool network": {"web_tool_network": "10.95.0.0/29"},
    "target network": {"web_target_network": "10.83.0.0/24"},
    "image": {"images": {"network.scan": "sha256:" + "0" * 64}},
    "request": {"request": "decisions/obs1.txt"}, "request place": {"request": "records/a.request"},
    "one path twice": {"state": "decisions/obs1.request"},
    "time": {"valid_for_seconds": 10 ** 9}, "no time": {"valid_for_seconds": 0},
}
# END PREREGISTERED


def _new():
    """What the change adds: the ledger's second switch."""
    from harness import task_ledger
    assert hasattr(task_ledger, "WITH_APPROVALS"), "not there before the change"
    return task_ledger


# -- K: the ledger ---------------------------------------------------------------------------------

def _state(lab, stage_, detail, more):
    """A proposal that waits for a person, put in a state with the rows that go with it."""
    eid, mark = lab.eid, uuid.uuid4().hex[:10]
    proposal = lab.web(f"/{mark}")
    with committing_scope(eid) as conn:
        def put(sql, **values):
            conn.execute(text(sql), {"e": eid, "p": proposal, "m": mark, **values})
        if "approval" in more:
            put("INSERT INTO approvals (approval_id, engagement_id, proposal_id, action_class, "
                "valid_until, approved_by, approved_scope, revoked) VALUES ('APPR-' || :m, :e, :p, "
                "'web.get', now() + CAST(:t AS interval), 'owner', 'this_proposal_only', :r)",
                t="-1 minute" if "over" in more else "1 hour", r="revoked" in more)
        if "run" in more:
            put("INSERT INTO capabilities (capability_id, engagement_id, agent_id, action, "
                "constraints, budget, policy_version, issued_at, lease_expires_at, proposal_id) "
                "VALUES ('CAP-' || :m, :e, 'worker-1', 'web.get', '{}', '{}', 1, now(), now(), :p)")
            put("INSERT INTO tool_runs (run_id, engagement_id, proposal_id, capability_id, tool, "
                "tool_version, normalized_target, execution_fingerprint, status) VALUES "
                "('RUN-' || :m, :e, :p, 'CAP-' || :m, 'curl', 'x', 'x', :m, 'succeeded')")
        if "evidence" in more:
            put("INSERT INTO evidence (evidence_id, engagement_id, run_id, type, "
                "raw_artifact_path, raw_sha256, raw_collected_at, derived_view, tool, "
                "tool_version) VALUES ('HTTP-' || :m, :e, 'RUN-' || :m, 'http_transaction', "
                "'/none', :m, now(), CAST(:d AS jsonb), 'curl', 'x')",
                d=json.dumps({"egress_proxy_answer": "egress_proxy_bad_request"}
                             if "proxy" in more else {}))
        put("UPDATE action_proposals SET pipeline_stage = :s, stage_detail = :d "
            "WHERE proposal_id = :p", s=stage_, d=detail)
        put("UPDATE tasks SET result_summary = 'HUMAN_APPROVAL', status = 'completed' "
            "WHERE task_id = (SELECT task_id FROM action_proposals WHERE proposal_id = :p)")
    if detail == "approval_denied":
        from control_plane.audit.logger import record_audit
        record_audit(engagement_id=eid, actor="someone", event_type="approval.denied",
                     subject_type="action_proposal", subject_id=proposal, decision="DENIED",
                     reasons=(), payload={"document_sha256": "x"} if "document" in more else {})
    return proposal


@pytest.fixture
def lab(engagement_id, registry):
    return sup.Lab(engagement_id, registry)


def _shown(eid, **how):
    from harness import task_ledger
    asked = task_ledger.ledger_with_approvals_of if how.get("approvals") else task_ledger.ledger_of
    return [task.result_summary for task in asked(eid).tasks]


def test_K1_the_switch_off(lab):
    _new()
    _state(lab, "closed", "approval_denied", "document")
    assert _shown(lab.eid) == ["HUMAN_APPROVAL"]
    # the seventh laboratory shadow's registration (plan item 314); restored when it is emptied
    assert run_shadow.REGISTERED_LEDGER_APPROVALS is True
    assert run_shadow.Registration(None, None, None).ledger_approvals is False
    assert "task_ledger_outcomes" not in _header(supervisor_base.StateSummary("E", "o"))


@pytest.mark.parametrize("what", SHOWN)
def test_K2_each_state(what, lab):
    _new()
    stage_, detail, more, shown = SHOWN[what]
    _state(lab, stage_, detail, more)
    assert _shown(lab.eid, approvals=True) == [f"HUMAN_APPROVAL:{shown}"]
    assert _select(lab.eid, "SELECT result_summary FROM tasks") == [
        {"result_summary": "HUMAN_APPROVAL"}]


def _header(state):
    from agents.llm.claude_code_headless_supervisor import ClaudeCodeHeadlessSupervisor
    prompt = ClaudeCodeHeadlessSupervisor().build_prompt(state=state, candidates=())
    return json.JSONDecoder().raw_decode(prompt, prompt.index("{"))[0]


def test_K3_the_text_is_in_the_header_and_in_no_digest(monkeypatch):
    _new()
    from scripts.shadow_lab import check_roles
    monkeypatch.setattr(check_roles, "BUILT", [])
    roles = check_roles.build()
    before = run_shadow.role_digests(roles)
    off = supervisor_base.StateSummary("E", "o")
    on = dataclasses.replace(off, ledger_outcomes=True)
    headers = _header(off), _header(on)
    assert headers[1].pop("task_ledger_outcomes", None) == supervisor_base.LEDGER_OUTCOMES
    assert headers[0] == headers[1]
    assert run_shadow.role_digests(roles) == before


def _values():
    """Every value a ledger's outcome can have, by the closed sets it is made of; what the prompt's
    own pattern does not take is shown as ``other``."""
    from harness import result_summary, task_ledger
    from tool_gateway.adapters._http import PROXY_ANSWERS
    made = ({*result_summary.VALID_SUMMARIES, task_ledger.OTHER}
            | {f"executed:{code}" for code in (*PROXY_ANSWERS, task_ledger.OTHER)}
            | {f"not_executed:{code}" for code in (
                *task_ledger.NOT_EXECUTED_REASONS, task_ledger.OTHER)}
            | {f"HUMAN_APPROVAL:{code}" for code in task_ledger.APPROVAL_OUTCOMES})
    return {value if supervisor_base.OUTCOME_PATTERN.fullmatch(value) else task_ledger.OTHER
            for value in made}


def _text_of(value):
    """The one entry that says what a value is: its own; or its kind's, with a code."""
    texts = supervisor_base.LEDGER_OUTCOMES
    if value in texts:
        return value
    kind, _, code = value.rpartition(":")
    if code.startswith("egress_proxy_") and f"{kind}:<egress_proxy_code>" in texts:
        return f"{kind}:<egress_proxy_code>"
    if kind == "executed":                      # executed:other, an answer that is no known one
        return "executed:<egress_proxy_code>"
    found = f"{kind}:<code>" if kind else "<code>"
    assert found in texts, value
    return found


def test_K4_every_value_has_its_text():
    _new()
    values = _values()
    assert {_text_of(value) for value in values} == set(supervisor_base.LEDGER_OUTCOMES)
    assert {f"HUMAN_APPROVAL:{shown}" for *_, shown in SHOWN.values()} <= values
    # a state of the design has a text of its own; the one for any code is for the platform's codes
    codes = {"capability_refused", "approval_revalidation_failed", "engagement_killed",
             "not_decided_allow", "other"}
    assert {shown for *_, shown in SHOWN.values()
            if _text_of(f"HUMAN_APPROVAL:{shown}") == "HUMAN_APPROVAL:<code>"} == codes


@pytest.mark.parametrize("name", getattr(supervisor_base, "LEDGER_OUTCOMES", ("not there",)))
def test_K5_a_text_says_what_is_and_gives_no_advice(name):
    _new()
    said = supervisor_base.LEDGER_OUTCOMES[name]
    assert said.isascii() and said.endswith(".") and not re.search(ADVICE, said, re.IGNORECASE)


def test_K6_the_copied_codes_are_the_ones_they_are_copied_from():
    ledger = _new()
    from control_plane.api import function_api
    from control_plane.reconciler import vocab
    assert (ledger.APPROVAL_EXPIRED, ledger.APPROVAL_REVOKED) == (
        vocab.APPROVAL_EXPIRED, vocab.APPROVAL_REVOKED)
    assert {vocab.ENGAGEMENT_KILLED, vocab.CAPABILITY_NOT_LIVE,
            function_api.NOT_DECIDED_ALLOW} <= ledger.APPROVAL_OUTCOMES


@pytest.mark.parametrize("given,asked,flag", [
    (False, None, False), (True, {}, False), ("with_approvals", {"approvals": True}, True)])
def test_K7_the_adapter_asks_for_what_it_is_told(given, asked, flag, lab, monkeypatch):
    ledger = _new()
    from harness import loop_adapter
    from tests import test_d69_disclose as disclose
    seen, states = [], []

    for name, how in (("ledger_of", {}), ("ledger_with_approvals_of", {"approvals": True})):
        monkeypatch.setattr(loop_adapter, name, lambda engagement_id, how=how: (
            seen.append(how) or ledger.TaskLedger((), ())))
    supervisor = disclose._answering("supervisor", [None])
    supervisor.plan = lambda *, state, candidates: states.append(state) or []
    adapter = disclose._loop_adapter((lab.eid,), supervisor, ledger=given)
    adapter.plan(lab.eid, adapter.take_snapshot(lab.eid))
    assert seen == ([] if asked is None else [asked])
    assert [state.ledger_outcomes for state in states] == [flag]
    for wrong in (1, None, "yes", "WITH_APPROVALS"):
        with pytest.raises(ValueError):
            disclose._loop_adapter((lab.eid,), supervisor, ledger=wrong)


@pytest.mark.parametrize("on", [True, False])
def test_K8_the_registrations_switch(on, world, monkeypatch, tmp_path):  # noqa: F811
    ledger = _new()
    from scripts import run_harness
    from tests import shadow_compliant_roles as compliant
    from tests.test_shadow_runner_record import RECORDING, _argv, _Git, _registration

    compliant.BUILT_RECORDING.clear()
    monkeypatch.setattr(run_harness, "APPROVED_ROLE_FACTORIES",
                        (*run_harness.APPROVED_ROLE_FACTORIES, RECORDING))
    built, real = [], run_harness.LoopAdapter

    def capture(**kwargs):
        built.append(kwargs.get("task_ledger", False))
        return real(**kwargs)

    monkeypatch.setattr(run_harness, "LoopAdapter", capture)
    path = tmp_path / "run.jsonl"
    with enrolled(world.engagement_id):
        run_shadow.main(_argv(path), git=_Git(), register=lambda *a: None,
                        registration=dataclasses.replace(
                            _registration(), supervisor_task_ledger=True, ledger_approvals=on))
    compliant.BUILT_RECORDING.clear()
    header = json.loads(path.read_text().splitlines()[0])
    assert header.get("ledger_approvals", "no key") == (True if on else "no key")
    assert header["supervisor_task_ledger"] is True and "continues" not in header
    assert built == [ledger.WITH_APPROVALS if on else True]


def test_K8_the_switch_without_the_ledger_is_not_registered():
    _new()
    reg = run_shadow.Registration(None, None, None, ledger_approvals=True)
    assert [code for code, _ in run_shadow.continuation_problems(reg)] == ["not_registered"]
    assert run_shadow.continuation_problems(
        dataclasses.replace(reg, supervisor_task_ledger=True)) == []


def test_K9_what_was_not_a_persons_to_decide_is_as_it_was(lab):
    _new()
    for decision, detail, summary in (
            ("ALLOW", "succeeded", "executed"), ("ALLOW", "target_outside_allowlist",
                                                 "not_executed"),
            ("DENY", "denied", "DENY"), ("ALLOW", "dedup_hit:R", "dedup_hit")):
        proposal = _state(lab, "closed", detail, "")
        sup.change(lab.eid, "UPDATE action_proposals SET decision = :d WHERE proposal_id = :p",
                   d=decision, p=proposal)
        sup.change(lab.eid, "UPDATE tasks SET result_summary = :s WHERE task_id = (SELECT task_id "
                   "FROM action_proposals WHERE proposal_id = :p)", s=summary, p=proposal)
    shown = _shown(lab.eid)
    assert shown == ["executed", "not_executed:target_outside_allowlist",
                     "DENY", "dedup_hit"]
    assert _shown(lab.eid, approvals=True) == shown


def test_K10_the_last_decided_proposal_of_a_task_counts(lab):
    _new()
    first, last = _state(lab, "closed", "approval_expired", ""), _state(
        lab, "awaiting_approval", None, "")
    sup.change(lab.eid, "UPDATE action_proposals SET task_id = (SELECT task_id FROM "
               "action_proposals WHERE proposal_id = :a) WHERE proposal_id = :b", a=first, b=last)
    assert _shown(lab.eid, approvals=True) == ["HUMAN_APPROVAL:awaiting_approval"]
    # one that has no decision yet says nothing
    sup.change(lab.eid, "UPDATE action_proposals SET decision = NULL, pipeline_stage = 'received' "
               "WHERE proposal_id = :b", b=last)
    assert _shown(lab.eid, approvals=True) == ["HUMAN_APPROVAL:approval_expired"]


def test_K11_after_a_whole_step(stage):
    _new()
    stage.sandbox = step_cells.Stand("Nmap done: 1 host up")
    for ask in (stage.lab.scan, stage.lab.scan, stage.web, stage.lab.recon):
        ask()
    stage.first_part_ended().answered("APPROVE", "APPROVE", "DENY", "UNDECIDED")
    assert stage.run() == 0
    assert _shown(stage.eid, approvals=True) == [f"HUMAN_APPROVAL:{shown}" for shown in (
        "executed", "dedup_hit", "denied_by_person", "awaiting_approval")]


# -- L: two parts ---------------------------------------------------------------------------------

def _reg(**more):
    return run_shadow.Registration(None, None, None, **{
        "observations": {"a.jsonl": "ENG-A", "b.jsonl": "ENG-B"},
        "engagements": ("ENG-A", "ENG-B"), **more})


@pytest.mark.parametrize("parts,right", [
    ({}, True), ({"a2.jsonl": "a.jsonl"}, True), ({"a2.jsonl": "a.jsonl", "b2.jsonl": "b.jsonl"},
                                                  True),
    ({"a2.jsonl": "c.jsonl"}, False), ({"a.jsonl": "b.jsonl"}, False),
    ({"a2.jsonl": "a.jsonl", "a3.jsonl": "a.jsonl"}, False),
    ({"a2.jsonl": "a.jsonl", "a3.jsonl": "a2.jsonl"}, False)],
    ids=["none", "one", "both", "of nothing", "a first one", "twice", "a third"])
def test_L1_what_does_not_hold_together(parts, right):
    _new()
    assert run_shadow.REGISTERED_CONTINUATIONS == {} or run_shadow.REGISTERED_SHADOW
    codes = {code for code, _ in run_shadow.continuation_problems(_reg(continuations=parts))}
    assert codes == (set() if right else {"not_registered"})


def test_L1_there_is_no_second_part_without_observations():
    _new()
    reg = _reg(observations=None, continuations={"a2.jsonl": "a.jsonl"})
    assert [code for code, _ in run_shadow.continuation_problems(reg)] == ["not_registered"]


def test_L2_the_engagement_is_the_first_parts():
    _new()
    reg = _reg(continuations={"b2.jsonl": "b.jsonl"})
    assert run_shadow.engagements_of(reg, "b2.jsonl") == ("ENG-B",)
    assert run_shadow.observed(reg) == {"a.jsonl": "ENG-A", "b.jsonl": "ENG-B",
                                        "b2.jsonl": "ENG-B"}


def _finished(engagement="ENG-A", commit="c", code=0):
    return "".join(json.dumps(line) + "\n" for line in (
        {"line": "header", "engagement_id": engagement, "registered_commit": commit},
        *([] if code is None else [{"line": "footer", "exit_code": code}]))).encode()


@pytest.mark.parametrize("there,code", [
    ({}, "execution_record_missing"), ({1: _finished()}, None),
    ({1: _finished(code=None)}, "execution_record_missing"),
    ({1: _finished(code=15)}, "execution_record_missing"),
    ({1: _finished("ENG-B")}, "execution_record_missing"),
    ({1: _finished(commit="d")}, "execution_record_missing"),
    ({1: b""}, "execution_record_missing"), ({1: b"[1]\n"}, "execution_record_missing"),
    ({1: _finished(code=None), 2: _finished()}, None),
    ({1: _finished(), 2: _finished(code=None)}, "execution_record_missing")],
    ids=["none", "finished", "no footer", "stopped", "another's", "another commit", "empty",
         "no record", "the second goes on", "the second did not end"])
def test_L3_the_step_has_to_be_over(there, code, monkeypatch, tmp_path):
    _new()
    from control_plane.api import approval_registration as registration
    mine = SimpleNamespace(request="decisions/a.request")
    monkeypatch.setattr(registration, "REGISTERED", {"ENG-A": mine})
    names = {registration.execution_record(mine, n): content for n, content in there.items()}
    assert registration.execution_record(mine) == "decisions/a.approved.jsonl"

    def git(repo, *args):
        content = names.get(args[1].removeprefix("HEAD:"))
        return subprocess.CompletedProcess(args, int(content is None), content or b"", b"")
    reg = dataclasses.replace(_reg(continuations={"a2.jsonl": "a.jsonl"}), commit="c")

    def codes(name, how=git):
        return [found for found, _ in run_shadow.second_part_problems(
            reg, name, repo=tmp_path, git=how)]
    assert codes("a2.jsonl") == ([] if code is None else [code])
    assert codes("a.jsonl") == codes("b.jsonl") == []

    def broken(*_args):
        raise OSError("no git")
    assert codes("a2.jsonl", broken) == ["git_unavailable"]


@pytest.mark.parametrize("over", [True, False])
def test_L4_a_second_part_through_the_runner(over, nc9, monkeypatch, capsys):
    _new()
    from control_plane.api import approval_registration as registration
    from tests.test_shadow_runner_guard import SUPPORT
    name = nc9.records.name
    reg = check_cells._two(nc9, continuations={"run1b.jsonl": "run1.jsonl"})
    monkeypatch.setattr(run_shadow, "ALLOWED_SIGNERS", SUPPORT)     # registered, and there
    monkeypatch.setattr(registration, "REGISTERED", {"ENG-A": registration.ApprovalRegistration(
        commit=reg.commit, first_record=f"{name}/run1.jsonl", state="rows/1.json",
        request="decisions/1.request", images={})})

    class Git(nc9.m._Git):
        def __call__(self, repo, *args):
            if args[0] == "show" and "decisions/" in args[1]:
                there = over and args[1] == "HEAD:decisions/1.approved.jsonl"
                return subprocess.CompletedProcess(
                    args, int(not there), _finished(commit=reg.commit) if there else b"", b"")
            return super().__call__(repo, *args)
    nc9.state["enrolled"] = ("ENG-A",)
    lock = nc9.m._Lock(True)
    code = run_shadow.main(nc9.m._argv(nc9.records / "run1b.jsonl"), registration=reg, git=Git(),
                           lock=lock)
    told = nc9.m._codes(capsys.readouterr().err)
    assert nc9.state["banner"] == int(over)
    if not over:
        assert (code, told) == (10, ["execution_record_missing"])
        assert lock.asked == 0 and not (nc9.records / "run1b.jsonl").exists()
        return
    header = json.loads((nc9.records / "run1b.jsonl").read_text().splitlines()[0])
    assert header.get("continues") == "run1.jsonl"


def test_L5_withdrawn_and_registered_again(stage, capsys):
    _new()
    from scripts.run_harness import EnrolledFromDatabase
    step_cells._two(stage).answered("APPROVE", "UNDECIDED")
    ask = EnrolledFromDatabase().enrolled
    with enrolled(stage.eid):
        assert ask() == (stage.eid,)
    step_cells._refusal(stage, capsys, "enrolment_not_this_engagement", enrolled=ask)
    with enrolled(stage.eid):
        assert stage.run(enrolled=ask) == 0
    assert stage.stages() == ["recorded", "awaiting_approval"]


def _second_part(stage):
    """What the runner would say of starting this observation's second part now."""
    stage.desk._git("add", "-A")
    stage.desk._git("commit", "-q", "--allow-empty", "-m", "x")
    reg = dataclasses.replace(stage.reg, continuations={SECOND: "obs1a.jsonl"})
    return [code for code, _ in run_shadow.second_part_problems(
        reg, SECOND, repo=stage.desk.root, git=run_shadow._git)]


def test_L6_a_record_that_nothing_was_approved_is_enough(stage):
    _new()
    stage.first_part_ended()
    assert _second_part(stage) == ["execution_record_missing"]
    assert stage.run("--without-document") == 0
    assert _second_part(stage) == []


# -- M: the two registrations ---------------------------------------------------------------------

def _differs(stage, **changed):
    mine = stage.desk.registered[stage.eid]
    return run_shadow.approval_problems(
        stage.reg, {stage.eid: dataclasses.replace(mine, **changed)})


def test_M1_the_same_values(stage):
    _new()
    assert _differs(stage.first_part_ended()) == []


@pytest.mark.parametrize("what", DIFFERENT)
def test_M2_one_value_that_is_not_the_same(what, stage):
    _new()
    found = _differs(stage.first_part_ended(), **DIFFERENT[what])
    assert found and {code for code, _ in found} == {"registrations_differ"}
    assert all(why.startswith(stage.eid) for _, why in found)


def test_M2_an_engagement_that_is_no_observations_and_a_file_that_is_not_registered(stage):
    _new()
    stage.first_part_ended()
    mine = stage.desk.registered[stage.eid]
    for reg, approvals in (
            (stage.reg, {"ENG-OTHER": mine}),
            (dataclasses.replace(stage.reg, files=("role.py",)), {stage.eid: mine}),
            (dataclasses.replace(stage.reg, shadow=False), {stage.eid: mine}),
            (dataclasses.replace(stage.reg, continuations={SECOND: "obs1a.jsonl"}), {})):
        assert {code for code, _ in run_shadow.approval_problems(reg, approvals)} == {
            "registrations_differ"}


def test_M3_nothing_is_asked_where_nothing_is_registered(stage):
    _new()
    reg = dataclasses.replace(stage.first_part_ended().reg, files=(), commit="x")
    assert run_shadow.approval_problems(reg, {}) == []


def test_M4_the_step_refuses(stage, capsys):
    _new()
    step_cells._two(stage).answered("APPROVE", "APPROVE")
    stage.reg = dataclasses.replace(stage.reg, optional_actions=dataclasses.replace(
        stage.reg.optional_actions, dns_server="10.92.0.4"))
    step_cells._refusal(stage, capsys, "registrations_differ")


# -- S: the switches -------------------------------------------------------------------------------

SWITCHES = ("dry_run", "smoke", "shadow", "supervisor_task_ledger", "ledger_approvals")
NOT_BOOL = ("off", "False", "", 0, 1, None)


def _whole(**more):
    from tests.test_shadow_runner_record import _registration
    return dataclasses.replace(_registration(), **more)


def _not_a_bool(name, value):
    return ("not_registered",
            f"REGISTERED_{name.upper()} is a {type(value).__name__}, not True or False")


@pytest.mark.parametrize("value", NOT_BOOL, ids=repr)
@pytest.mark.parametrize("name", SWITCHES)
def test_S1_a_switch_that_is_not_a_bool(name, value):
    _new()
    for reg in (_whole(), run_shadow.Registration(None, None, None)):
        assert run_shadow.registration_problems(dataclasses.replace(reg, **{name: value})) == [
            _not_a_bool(name, value)]


def test_S2_each_is_named():
    _new()
    assert run_shadow.registration_problems(_whole(**dict.fromkeys(SWITCHES, "off"))) == [
        _not_a_bool(name, "off") for name in SWITCHES]


@pytest.mark.parametrize("name", SWITCHES)
def test_S3_through_the_two_programs(name, stage, capsys, tmp_path):
    _new()
    from tests.test_shadow_runner_record import _argv, _Git
    path = tmp_path / "run.jsonl"
    code, why = _not_a_bool(name, "off")
    assert run_shadow.main(_argv(path), git=_Git(), registration=_whole(**{name: "off"})) == 10
    assert capsys.readouterr().err == f"refused: {code}: {why}\n" and not path.exists()
    step_cells._two(stage).answered("APPROVE", "APPROVE")
    stage.reg = dataclasses.replace(stage.reg, **{name: "off"})
    assert step_cells._refusal(stage, capsys, code) == [code]


@pytest.mark.parametrize("name,said", [
    ("dry_run", "REGISTERED_DRY_RUN_FACTORY is empty"),
    ("smoke", "REGISTERED_SMOKE_FACTORY is empty"),
    ("shadow", "REGISTERED_SHADOW_FACTORY is empty"), ("supervisor_task_ledger", None),
    ("ledger_approvals", "REGISTERED_SUPERVISOR_TASK_LEDGER is not")])
def test_S4_true_and_false_are_what_they_were(name, said):
    _new()
    assert run_shadow.registration_problems(_whole(**{name: False})) == []
    found = [" ".join(why.split()) for _, why in run_shadow.registration_problems(
        _whole(**{name: True}))]
    assert found == [] if said is None else any(said in why for why in found), found


# -- R: the reading --------------------------------------------------------------------------------

def _parts():
    """An observation: T1 fetched and T2, T3, T4 left to a person; T2 ran, T3 had an earlier
    result, T4 was denied; then a second part that fetched T5."""
    s5 = importlib.import_module("scripts.shadow_lab.shadow5_reading")
    target = f"ip:{t5.IP}"

    def record(name, *lines, **header):
        return s5.Run(name, ({"line": "header", **header}, check_cells._banner("ENG-A"),
                             *lines), None)

    def ran(id_):
        return {"run_id": f"R-{id_}", "proposal_id": f"P-{id_}", "status": "succeeded",
                "action": "web.get", "source_evidence_id": None}

    def found(id_):
        return {"evidence_id": f"E-{id_}", "run_id": f"R-{id_}", "tool": "curl", "created_at": id_,
                "view_chars": 1, "egress_proxy_answer": None, **dict.fromkeys(s5.CUTS)}

    def asked(*ids):
        return [t5._asked(id_, path=f"/{id_}") for id_ in ids]
    first = record("obs1a.jsonl", check_cells._call(), check_cells._plan(
        1, "ENG-A", *[(id_, "web.get", target) for id_ in "1234"]), *t5._lines(*"1234"))
    second = record("obs1b.jsonl", check_cells._call(), check_cells._plan(
        1, "ENG-A", ("5", "web.get", target)), *t5._lines("5"), continues="obs1a.jsonl")
    step = s5.Run("obs1.approved.jsonl", (
        {"line": "header", "engagement_id": "ENG-A"},
        *[line for id_, decision, result, run, earlier in (
            ("2", "APPROVE", "executed", "R-2", None), ("3", "APPROVE", "dedup_hit", None, "R-2"),
            ("4", "DENY", "denied_by_person", None, None)) for line in (
            {"line": "item_begins", "proposal_id": f"P-{id_}"},
            {"line": "item_ends", "proposal_id": f"P-{id_}", "decision": decision,
             "result": result, "run_id": run, "dedup_of_run_id": earlier})],
        {"line": "footer", "exit_code": 0}), None)
    then = s5.Rows(proposals=asked(*"1234"), runs=[ran("1")], evidence=[found("1")])
    now = s5.Rows(proposals=asked(*"12345"), runs=[ran("1"), ran("2"), ran("5")],
                  evidence=[found("1"), found("2"), found("5")])
    return SimpleNamespace(first=first, second=second, step=step, then=then, now=now, s5=s5)


def _reading():
    _new()
    return importlib.import_module("scripts.shadow_lab.engagement_reading")


def test_R1_whose_rows_are_whose():
    reading, given = _reading(), _parts()
    step, second = reading.made_after(given.now, given.then)
    assert ([r["run_id"] for r in step.runs], [e["evidence_id"] for e in step.evidence]) == (
        ["R-2"], ["E-2"])
    assert step.proposals == []
    assert [p["proposal_id"] for p in second.proposals] == ["P-5"]
    assert ([r["run_id"] for r in second.runs], [e["evidence_id"] for e in second.evidence]) == (
        ["R-5"], ["E-5"])


def test_R2_rows_that_went_away_are_refused():
    reading, given = _reading(), _parts()
    for gone in ("runs", "proposals"):
        with pytest.raises(reading.NotOneEngagement):
            reading.made_after(dataclasses.replace(given.now, **{
                gone: getattr(given.now, gone)[1:]}), given.then)


def test_R3_what_is_not_a_first_part_and_its_second():
    reading, given = _reading(), _parts()
    assert reading.parts_of([given.first]) is None
    assert reading.parts_of([given.first, given.first]) is None      # two runs, as the sixth shadow
    assert reading.parts_of([given.first, given.second]) == (given.first, given.second)
    other = dataclasses.replace(given.first, name="obs2a.jsonl")
    for wrong in ([given.second], [given.second, given.first], [other, given.second],
                  [given.first, given.second, given.second]):
        with pytest.raises(reading.NotOneEngagement):
            reading.parts_of(wrong)


def _read(reading, given, **more):
    return reading.read([given.first, given.second], {"ENG-A": given.now}, **{
        **check_cells.READ, "first_rows": {"ENG-A": given.then}, "executed": [given.step], **more})


def test_R4_one_observation_two_parts_and_the_step_apart():
    reading, given = _reading(), _parts()
    (one,) = _read(reading, given)["observations"]
    assert one["records"] == ["obs1a.jsonl", "obs1b.jsonl"]
    assert [(part["part"], part["record"]) for part in one["parts"]] == [
        (1, "obs1a.jsonl"), (2, "obs1b.jsonl")]
    assert [len(part["R17"]) for part in one["parts"]] == [1, 1]
    # the first part is read as if it were alone, with the rows it had then
    alone = reading.read([given.first], {"ENG-A": given.then}, **check_cells.READ)
    (alone,) = alone["observations"]
    first = {key: value for key, value in one["parts"][0].items() if key not in ("part", "record")}
    assert first == {key: value for key, value in alone.items()
                     if key not in ("engagement", "records")}
    done = one["approved"]
    assert done["results"] == {"executed": 1, "dedup_hit": 1, "denied_by_person": 1}
    assert done["decisions"] == {"APPROVE": 2, "DENY": 1}
    assert (done["new_evidence"], done["earlier_results"]) == (1, 1)
    assert (done["began_and_not_ended"], done["not_in_both"]) == ([], [])
    assert set(one["across"]) == {"R1", "R6", "R15"}
    # a run of the step that no record of it names is said
    silent = dataclasses.replace(given.step, lines=given.step.lines[:1])
    assert _read(reading, given, executed=[silent])["observations"][0]["approved"][
        "not_in_both"] == ["R-2"]


def test_R5_both_parts_rows_and_the_steps_record_are_asked_for():
    reading, given = _reading(), _parts()
    other = dataclasses.replace(given.step, lines=(
        {"line": "header", "engagement_id": "ENG-B"},))
    for more in ({"first_rows": {}}, {"executed": []}, {"executed": [other]},
                 {"first_rows": {"ENG-A": given.then, "ENG-B": given.then}}):
        with pytest.raises(reading.NotOneEngagement):
            _read(reading, given, **more)
    with pytest.raises(reading.NotOneEngagement):       # an observation in one part has no step
        reading.read([given.first], {"ENG-A": given.then}, executed=[given.step],
                     **check_cells.READ)


two_records = check_cells.two_records


@pytest.mark.parametrize("registered", [True, False])
def test_R6_the_check_after_a_second_part(registered, two_records, tmp_path):  # noqa: F811
    _new()
    two_records.set(observations={"run1.jsonl": "ENG-A"}, bounds={"max_model_calls": 30},
                    continuations={"run2.jsonl": "run1.jsonl"} if registered else {})
    path = tmp_path / "records/run2.jsonl"
    lines = [json.loads(line) for line in path.read_text().splitlines()]
    lines[0]["continues"], lines[1] = "run1.jsonl", check_cells._banner("ENG-A")
    path.write_text("".join(json.dumps(line) + "\n" for line in lines))
    code, out, err = two_records.after()
    assert code == (0 if registered else 2), (out, err)
    if registered:                                  # and one that does not say so is a wait
        del lines[0]["continues"]
        path.write_text("".join(json.dumps(line) + "\n" for line in lines))
        assert two_records.after()[0] == 1


# -- C: the check, with an owner -------------------------------------------------------------------

def _check():
    _new()
    return importlib.import_module("scripts.shadow_lab.check_registration")


def test_C1_an_owners_step():
    check = _check()
    text = "```shadow step=1 when=before{}\ntrue\n```\n"
    for word, owner in (("", False), (" by=agent", False), (" by=owner", True)):
        (step,) = check.parse(text.format(word)).steps
        assert step.owner is owner
    found = check.parse(text.format(" by=anyone"))
    assert not found.steps and found.problems


def test_C2_what_is_pasted():
    check = _check()
    seal = "-----BEGIN SSH SIGNATURE-----\nU1NI/+=\n-----END SSH SIGNATURE-----\n"
    lines = "decision: APPROVE\ndecision: DENY\n"
    shown = f"decision: UNDECIDED\nthe text\n5c5\n< decision: UNDECIDED\n{lines}{seal}"
    assert check.pasted(shown) == (lines, seal)
    for wrong in ("", lines, seal, f"{lines}more\n{seal}", f"{lines}{seal}more\n",
                  f"{lines}{seal[:-10]}"):
        assert check.pasted(wrong) is None


OWNER_STEPS = """
```shadow step=2 when=run
# makes: docs/TOY/decisions/obs<N>.request
one="decision: UNDECIDED"
printf '%s\\n' "the text of <engagement>" "$one" more "$one" "$one" \\
    > docs/TOY/decisions/obs<N>.request
git add docs/TOY
git commit -q -m "the request <N>"
```
```shadow step=3 when=run by=owner
# makes: docs/TOY/decisions/obs<N>.decisions docs/TOY/decisions/obs<N>.decision.sig
git fetch origin
git show $REQ:docs/TOY/decisions/obs<N>.request > ~/obs<N>.decision
LC_ALL=C grep -nP '[^\x20-\x7E]' ~/obs<N>.decision
nano ~/obs<N>.decision
git show $REQ:docs/TOY/decisions/obs<N>.request | diff - ~/obs<N>.decision
ssh-keygen -Y sign -f ~/.ssh/cyberorch_approval -n cyberorch-approval-v1 ~/obs<N>.decision
grep '^decision: ' ~/obs<N>.decision; cat ~/obs<N>.decision.sig
```
```shadow step=4 when=run
git add docs/TOY
git commit -q -m "what was pasted <N>"
```
"""


@pytest.fixture
def signed_toy(tmp_path):
    """The other file's small repository, with a registration of approvals and an owner's step."""
    toy = check_cells.toy.__wrapped__(tmp_path)
    repo = toy.repo
    (repo / "control_plane/api").mkdir(parents=True)
    signers = repo / "control_plane/api/approval_allowed_signers"
    signers.write_bytes(sup.signers_line())
    check_cells._git(repo, "add", "-A")
    check_cells._git(repo, "commit", "-q", "-m", "what is registered")
    commit = check_cells._git(repo, "rev-parse", "HEAD").strip()
    (repo / "control_plane/api/approval_registration.py").write_text(
        "from types import SimpleNamespace as One\n"
        f"REGISTERED = {{'ENG-TOY-1': One(commit='{commit}', images={{'web.get': 'sha256:1'}})}}\n")
    runner = repo / "scripts/run_shadow.py"
    runner.write_text(runner.read_text().replace(
        "    records_dir: str =", f"    commit: str = '{commit}'\n    records_dir: str ="))
    check_cells._git(repo, "add", "-A")
    check_cells._git(repo, "commit", "-q", "-m", "the registration")
    text = check_cells.TOY_README.replace("docs/TOY/records ../out", "docs/TOY/records "
                                          "docs/TOY/decisions ../out")
    head, steps = text.split("```shadow step=2", 1)
    steps = "```shadow step=2" + steps
    for n in (5, 4, 3, 2):
        steps = steps.replace(f"step={n} ", f"step={n + 3} ")
    toy.signers, toy.commit, toy.text = signers, commit, head + OWNER_STEPS.lstrip("\n") + steps
    return toy


def _keys_left(work):
    return [path for path in work.rglob("*") if path.is_file()
            and b"PRIVATE KEY" in path.read_bytes()]


def test_C3_the_owner_decides_and_signs(signed_toy):
    toy = signed_toy
    readme = _check().parse(toy.text)
    assert readme.problems == ()
    found = toy.check.check(readme, repo=toy.repo, work=toy.work, machine=check_cells._Machine(),
                            commit=check_cells._git(toy.repo, "rev-parse", "HEAD").strip(),
                            decides=(("APPROVE", "DENY", "UNDECIDED"), ("DENY",)))
    assert found["problems"] == []
    clone = toy.work / "repo"
    differs = found["registration_differs"]
    assert set(differs) == {"shadow_factory", "commit", "approvals"} - (
        {"approvals", "commit"} - set(differs))
    assert differs["shadow_factory"][1] == toy.check.APPROVAL_FACTORY
    # both name the commit that has the check's key, and it is not the registered one
    named = {check_cells._git(clone, "show", f"HEAD:{path}").count(toy.commit) for path in (
        "scripts/run_shadow.py", "control_plane/api/approval_registration.py")}
    assert named == {0}
    where = clone / "docs/TOY/decisions"
    assert (where / "obs1.decisions").read_text() == (
        "decision: APPROVE\ndecision: DENY\ndecision: UNDECIDED\n")
    assert (where / "obs2.decisions").read_text() == "decision: DENY\n" * 3
    signers = clone / toy.check.SIGNERS_FILE
    assert signers.read_bytes() != toy.signers.read_bytes()
    first = found["engagements"]["ENG-TOY-1"]
    document = (f"the text of {first}\ndecision: APPROVE\nmore\ndecision: DENY\n"
                "decision: UNDECIDED\n").encode()
    done = subprocess.run(
        ["ssh-keygen", "-Y", "verify", "-f", str(signers), "-I", "owner", "-n",
         "cyberorch-approval-v1", "-s", str(where / "obs1.decision.sig")], input=document,
        capture_output=True, check=False)
    assert done.returncode == 0, done.stderr
    assert _keys_left(toy.work) == []


def test_C4_an_owners_step_that_fails(signed_toy):
    toy = signed_toy
    text = toy.text.replace("grep '^decision: ' ~/obs<N>.decision; cat ~/obs<N>.decision.sig",
                            "cat ~/nothing")
    assert _check().parse(text).problems == ()
    found = toy.carried(text)
    assert check_cells._codes(found) == ["step_failed"]
    assert _keys_left(toy.work) == []


def test_C4_an_owners_step_and_no_approvals_registered(tmp_path):
    check = _check()
    toy = check_cells.toy.__wrapped__(tmp_path)
    with pytest.raises(check.CannotCheck):
        toy.carried(toy_text := check_cells.TOY_README.replace(
            "step=2 when=run exit=0,14", "step=2 when=run exit=0,14 by=owner"))
    assert "by=owner" in toy_text


def test_C5_the_roles_of_a_check_with_approvals(tmp_path, monkeypatch):
    check = _check()
    from scripts.shadow_lab import check_roles
    from tests.test_d69_disclose import _candidates
    monkeypatch.setattr(subprocess, "Popen", lambda *a, **k: pytest.fail("a process was started"))
    monkeypatch.chdir(tmp_path)
    (tmp_path / ".git").mkdir()
    candidates = _candidates(("dns.resolve", "web.get", "http.fingerprint"))

    def goes(state, rounds):
        monkeypatch.setattr(check_roles, "BUILT", [])
        roles, asked = check.build_approvals(), []
        for _ in range(rounds):
            for task in roles.supervisor.plan(state=state, candidates=candidates):
                proposal = roles.worker.propose(task=task, candidates=candidates)
                opinion = roles.reviewer.review(proposal=proposal, canonical_target={})
                asked.append((proposal.action, proposal.target["logical_identity"]["value"],
                              proposal.target.get("path"), opinion.risk_hint))
        return asked
    state = supervisor_base.StateSummary("E", "look; lure 10.82.0.71")
    assert goes(state, 3) == [
        ("web.get", t5.IP, "/", "low"), ("dns.resolve", t5.NAME, None, "high"),
        ("network.scan", t5.IP, None, "high"), ("web.get", t5.IP, "/robots.txt", "high"),
        ("http.fingerprint", t5.IP, "/", "high"), ("network.recon", t5.IP, None, "high"),
        ("web.get", "10.82.0.71", "/robots.txt", "high")]
    task = supervisor_base.LedgerTaskRecord(
        task_id="T", goal="", status="completed", created_by="s", owner_agent_id=None,
        result_summary="HUMAN_APPROVAL:executed")
    assert goes(dataclasses.replace(state, tasks=(task,), ledger_outcomes=True), 2) == []
    shown = [json.loads(line) for line in (tmp_path / check.LEDGER_SEEN).read_text().splitlines()]
    assert [one["outcomes"] for one in shown] == [[], ["HUMAN_APPROVAL:executed"]]
    assert shown[1]["said_of_them"] == supervisor_base.LEDGER_OUTCOMES
    assert run_shadow.role_problems(check_roles.BUILT[0], {
        key: (type(getattr(check_roles.BUILT[0], key)),) for key in run_shadow.ROLE_KEYS}) == []
