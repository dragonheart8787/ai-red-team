"""Regression tests of D69-NC-7's repair: the footer's token sums and a failed call's facts.

These are the cells T1, T2, N1 and F1-F4 of D69-NC-7's table (plan items 189-191), copied unchanged:
their pre-registration and first run are items 190 and 191, and that table is kept byte for byte in
tests/fixtures/d69_nc7/ (not collected). This file is not a pre-registered table; D69-NC-8 (plan
items 192-194) moved the table and copied these cells here, so that what D69-NC-7 repaired stays
tested. Mutations D69-NC7-4 to 6 run this file.

Every runner here is a fake that answers with stream-json lines written in this file; no CLI is
started, no model is called, no database is read, no container is created.
"""

from __future__ import annotations

import json
from types import SimpleNamespace

import pytest

from agents.base_agent import ProposedAction, ProposedTask
from agents.llm import headless
from agents.llm.claude_code_headless_reviewer import ClaudeCodeHeadlessReviewer
from agents.llm.claude_code_headless_supervisor import ClaudeCodeHeadlessSupervisor
from agents.llm.claude_code_headless_worker import ClaudeCodeHeadlessWorker
from agents.llm.reviewer_base import ReviewCall
from agents.llm.supervisor_base import StateSummary, SupervisorCall
from agents.llm.worker_base import ScopeCandidate, WorkerCall
from control_plane.canonicalizer.target import normalize_target
from scripts import run_harness, run_shadow

# The calls of T1, T2 and N1 (one round of the smoke record, plan item 187, and a Reviewer's
# cache read), and what a failed call reports in F1, F2 and F4.
FACT_FIELDS = ("api_key_source", "served_models", "num_turns", "cache_creation_input_tokens",
               "cache_read_input_tokens", "credential_expires_at_present")
FAILED_RESULT = {"is_error": True, "stop_reason": "refusal", "result": "", "num_turns": 2,
                 "usage": {"input_tokens": 21, "output_tokens": 4,
                           "cache_creation_input_tokens": 300, "cache_read_input_tokens": 50},
                 "modelUsage": {"claude-opus-5-5": {}}}
FAILED_FACTS = {"api_key_source": "none", "served_models": ("claude-opus-5-5",), "num_turns": 2,
                "cache_creation_input_tokens": 300, "cache_read_input_tokens": 50,
                "credential_expires_at_present": False}


# == T, N: the footer's sums =======================================================================


def _roles():
    return SimpleNamespace(
        supervisor=SimpleNamespace(calls=[
            SupervisorCall(0.0, input_tokens=7, output_tokens=11, num_turns=1)]),
        worker=SimpleNamespace(calls=[
            WorkerCall(0.0, input_tokens=2, output_tokens=479, api_key_source="none",
                       num_turns=2, cache_creation_input_tokens=2865,
                       cache_read_input_tokens=0),
            WorkerCall(0.0, input_tokens=2, output_tokens=499, api_key_source="none",
                       num_turns=3, cache_creation_input_tokens=0,
                       cache_read_input_tokens=1892)]),
        reviewer=SimpleNamespace(calls=[ReviewCall(0.0, 2, 1, cache_read_tokens=7)]),
        sandbox=object())


def _footer(tmp_path, roles):
    """The footer run_shadow writes after run_harness has fed its Record the calls and the stop."""
    record = run_shadow.Record(tmp_path / "nc7.jsonl")
    try:
        for role in ("supervisor", "worker", "reviewer"):
            for call in getattr(roles, role).calls:
                record.on_call(role, call)
        record.on_stop("cap_reached", 13, "rounds", run_harness.token_use(roles))
        record.footer(13)
    finally:
        record.close()
    return json.loads((tmp_path / "nc7.jsonl").read_text().splitlines()[-1])


def test_T1_cache_reads_are_summed_under_both_names_and_cache_creation_is_written(tmp_path):
    roles = _roles()
    assert run_harness.token_use(roles)["cache_read_tokens"] == 1892 + 7 == 1899
    footer = _footer(tmp_path, roles)
    assert footer["line"] == "footer"
    assert footer["token_use"]["cache_read_tokens"] == 1899
    assert footer.get("cache_creation_tokens") == 2865


def test_T2_the_token_cap_still_counts_input_and_output_only():
    assert run_harness.tokens_spent(_roles()) == 7 + 11 + 2 + 479 + 2 + 499 + 2 + 1 == 1003


def test_N1_the_footer_sums_the_calls_turns(tmp_path):
    assert _footer(tmp_path, _roles()).get("num_turns") == 1 + 2 + 3 == 6


# == F: a failed headless call's record ===========================================================

SCOPE = "SCOPE-NC7"
TARGET = "10.82.0.10"
CANDIDATES = (ScopeCandidate(scope_object_id=SCOPE, type="cidr", value="10.82.0.0/24",
                             allowed_actions=("network.scan",)),)
TASK = ProposedTask(goal="Scan port 2222 of 10.82.0.10", action="network.scan",
                    target={"logical_identity": {"type": "ip", "value": TARGET}},
                    scope_object_id=SCOPE)


def _stdout(result) -> str:
    return (json.dumps({"type": "system", "subtype": "init", "apiKeySource": "none"}) + "\n"
            + json.dumps({"type": "result", **result}) + "\n")


def _runner(out, returncode):
    def run(command, **kwargs):
        return SimpleNamespace(returncode=returncode, stdout=out, stderr="")
    return run


@pytest.fixture(autouse=True)
def _no_working_directory(monkeypatch):
    monkeypatch.setattr(headless.tempfile, "mkdtemp",
                        lambda prefix="": "/nonexistent/cyberorch-headless-nc7")


def _call(role, out, returncode):
    """The role's call over the fake CLI, and its last call record."""
    fake = _runner(out, returncode)
    if role == "worker":
        adapter = ClaudeCodeHeadlessWorker(runner=fake)
        adapter.propose(task=TASK, candidates=CANDIDATES, task_id="T-NC7")
    elif role == "supervisor":
        adapter = ClaudeCodeHeadlessSupervisor(runner=fake)
        adapter.plan(state=StateSummary(engagement_id="ENG-NC7", objective="o"),
                     candidates=CANDIDATES)
    else:
        adapter = ClaudeCodeHeadlessReviewer(runner=fake)
        proposal = ProposedAction(
            action="network.scan", target={"logical_identity": {"type": "ip", "value": TARGET}},
            authorization={"source": "engagement_scope", "scope_object_id": SCOPE},
            discovery={"source": "explicit_scope"}, task_id="T-NC7")
        opinion = adapter.review(proposal=proposal,
                                 canonical_target=normalize_target(proposal.target))
        assert opinion.risk_hint == "high"                  # _escalate's opinion
    return adapter.calls[-1]


def _record_line(tmp_path, role, call):
    record = run_shadow.Record(tmp_path / f"{role}.jsonl")
    try:
        record.on_call(role, call)
    finally:
        record.close()
    return json.loads((tmp_path / f"{role}.jsonl").read_text())


def _assert_failed_with_facts(tmp_path, role, returncode):
    with pytest.raises(headless.HeadlessError) as raised:
        headless.run_headless(command=["claude"], timeout_seconds=5,
                              runner=_runner(_stdout(FAILED_RESULT), returncode))
    assert getattr(raised.value, "call_facts", None) == FAILED_FACTS
    call = _call(role, _stdout(FAILED_RESULT), returncode)
    assert call.failed and call.failure_kind == "refusal"
    assert (call.input_tokens, call.output_tokens) == (21, 4)
    assert {f: getattr(call, f) for f in FACT_FIELDS} == FAILED_FACTS
    line = _record_line(tmp_path, role, call)
    assert (line["line"], line["failed"], line["failure_kind"]) == ("call", True, "refusal")
    assert {f: line.get(f) for f in FACT_FIELDS} == dict(
        FAILED_FACTS, served_models=list(FAILED_FACTS["served_models"]))


@pytest.mark.parametrize("returncode", [1, 0])
def test_F1_a_failed_worker_call_records_what_it_reported(tmp_path, returncode):
    _assert_failed_with_facts(tmp_path, "worker", returncode)


@pytest.mark.parametrize("returncode", [1, 0])
@pytest.mark.parametrize("role", ["supervisor", "reviewer"])
def test_F2_a_failed_supervisor_or_reviewer_call_records_what_it_reported(tmp_path, role,
                                                                           returncode):
    _assert_failed_with_facts(tmp_path, role, returncode)


@pytest.mark.parametrize("role", ["worker", "supervisor", "reviewer"])
def test_F3_a_call_with_no_event_reports_nothing_as_before(tmp_path, role):
    call = _call(role, "", 1)
    assert call.failed and call.api_key_source is None
    line = _record_line(tmp_path, role, call)
    assert line["failed"] is True
    assert [f for f in FACT_FIELDS if f in line] == []


def test_F4_a_refused_reply_records_what_the_successful_call_reported(tmp_path):
    payload = {"scope_object_id": "SCOPE-ELSEWHERE", "action": "network.scan",
               "target_type": "ip", "target_value": TARGET, "ports": "2222",
               "scan_type": "connect", "reason": "nc7", "writes_data": False,
               "changes_state": False}
    result = {"subtype": "success", "is_error": False, "num_turns": 3,
              "result": json.dumps(payload),
              "usage": {"input_tokens": 12, "output_tokens": 34,
                        "cache_creation_input_tokens": 3129, "cache_read_input_tokens": 77},
              "modelUsage": {"claude-opus-5-5": {}},
              "credential_expires_at": "2026-12-30T00:00:00Z"}
    call = _call("worker", _stdout(result), 0)
    assert call.failed and call.failure_kind == "unclassified"
    assert call.failure.startswith("unusable proposal: ")
    assert (call.input_tokens, call.output_tokens) == (12, 34)
    assert {f: getattr(call, f) for f in FACT_FIELDS} == {
        "api_key_source": "none", "served_models": ("claude-opus-5-5",), "num_turns": 3,
        "cache_creation_input_tokens": 3129, "cache_read_input_tokens": 77,
        "credential_expires_at_present": True}
    line = _record_line(tmp_path, "worker", call)
    assert line["api_key_source"] == "none" and line["num_turns"] == 3
