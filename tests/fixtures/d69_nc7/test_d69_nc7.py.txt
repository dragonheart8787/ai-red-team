"""D69-NC-7 (plan items 189-191): the mutation catalogues' anchors, the footer's token sums, and
what a failed headless call reported about itself.

Three gaps found after the smoke test (plan item 189). Four of D69's mutations had lost their
anchors and nothing said so: the mutation runner is not run by CI and no test looked at a
catalogue (C1-C3). The record's footer summed cache reads under a name the Worker's and the
Supervisor's calls do not carry, and said nothing of cache creation or of the CLI's turns (T1, T2,
N1). A failed headless call's record kept its tokens and dropped what the call reported about
itself, its ``apiKeySource`` included (F1-F4).

Every runner here is a fake that answers with stream-json lines written in this file; no CLI is
started, no model is called, no database is read, no container is created. C1-C3 read the
catalogues and the files they name, and write nothing.
"""

from __future__ import annotations

import glob
import importlib
import json
from pathlib import Path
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

ROOT = Path(__file__).resolve().parent.parent

# BEGIN PREREGISTERED
# (plan item 190; written before the first run, not to be changed after it)
#
# Mutations whose anchors no longer occur, found by the full scan of plan item 190 (step 1a), and
# left to a read-only investigation, mutation by mutation (plan item 189). KNOWN_STALE only
# shrinks: a mutation repaired is removed from it in the same change; a mutation not on it that
# goes stale fails C1.
KNOWN_STALE = (
    "D63-n", "D66-E-c", "D66-E-d",
    "D68-S2-g", "D68-S2-h", "D68-S2-j", "D68-S3-a", "D68-S3-b", "D68-S3-d", "D68-S3-e",
    "D68-S4-j", "D68-S5-b", "D68-S5-h", "D68-DP15-v",
)
# Mutations with no Edit (SQL, build_sql or prepare only), excluded from C1: their precondition is
# not text, and checking it needs the database (plan item 189). Step 1a's list, by catalogue.
NO_EDIT = (
    # scripts/mutations_d62_d63.py
    "M3a", "M3b", "M3c", "M13", "M14", "D63-i", "D63-j", "D61-r6",
    # scripts/mutations_d64.py
    "D64-5-t", "D64-5-u", "D64-5-v", "D64-5-w", "D64-5-x",
    "D64-6a-a", "D64-6a-b", "D64-6a-c", "D64-6a-d", "D64-6a-e", "D64-6a-f", "D64-6a-g",
    "D64-6a-h", "D64-6a-i", "D64-6a-j",
    "D64-P1-a", "D64-P1-c", "D64-P1-d", "D64-P1-e", "D64-P1-f", "D64-P1-g", "D64-P1-h",
    "D64-P1-i", "D64-P1-j", "D64-P1-k", "D64-P1-l",
    "D64-P6-a", "D64-P6-b", "D64-P6-c",
    "D64-C2-c", "D64-C2-d", "D64-C2-e", "D64-C2-f", "D64-C2-g", "D64-C2-h", "D64-C2-i",
    "D64-C2-j", "D64-C2-k",
    "D64-C4-ab", "D64-C4-ac", "D64-C4-ad", "D64-C4-ae",
    # scripts/mutations_d68.py
    "D68-S2-l", "D68-DP15-r", "D68-DP15-s", "D68-DP15-aa", "D68-DP15-bt",
    # scripts/mutations_d69.py
    "D69-H2-5", "D69-H5-27", "D69-H5-28", "D69-H5-50", "D69-H5-53",
)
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
#
# | id | input                                         | assertion                             |
# |----|-----------------------------------------------|---------------------------------------|
# | C1 | each catalogue scripts/mutations_*.py; one    | each Edit.old occurs Edit.count times |
# |    | cell per mutation that is not retired, has an | in its file, counted as the runner    |
# |    | Edit and is not in KNOWN_STALE                | applies them (in memory, an entry's   |
# |    |                                               | later edit after its earlier ones)    |
# | C2 | the same catalogues                           | the mutations C1 leaves out as stale  |
# |    |                                               | are exactly the 14 of KNOWN_STALE, and|
# |    |                                               | each is still stale (some Edit occurs |
# |    |                                               | other than Edit.count times)          |
# | C3 | the same catalogues                           | the mutations with no Edit are exactly|
# |    |                                               | NO_EDIT, and none of them has an Edit |
# | T1 | Worker calls with cache_read_input_tokens     | run_harness.token_use's and the       |
# |    | 1892 and cache_creation_input_tokens 2865, a  | footer's token_use cache_read_tokens  |
# |    | Reviewer call with cache_read_tokens 7, fed to| are 1899; the footer's new            |
# |    | run_shadow.Record as run_harness feeds it     | cache_creation_tokens is 2865         |
# | T2 | the same calls                                | run_harness.tokens_spent is input     |
# |    |                                               | plus output only                      |
# | N1 | the same calls (num_turns 2, 3 and 1)         | the footer's new num_turns is their   |
# |    |                                               | sum, 6                                |
# | F1 | the Worker; init "none" and one result        | HeadlessError carries call_facts      |
# |    | FAILED_RESULT; exit 1 and exit 0 (the two     | FAILED_FACTS; the failed WorkerCall   |
# |    | points where run_headless raises with a       | carries FAILED_FACTS and the tokens;  |
# |    | result in hand)                               | its record line carries FACT_FIELDS;  |
# |    |                                               | failure_kind is "refusal", as before  |
# | F2 | F1's input, the Supervisor and the Reviewer   | the same, for SupervisorCall and for  |
# |    | (its _escalate)                               | the Reviewer's ReviewCall             |
# | F3 | each role; empty stdout, exit 1 (no event)    | api_key_source is None; the record    |
# |    |                                               | line has none of FACT_FIELDS, as      |
# |    |                                               | before                                |
# | F4 | the Worker; init "none", a successful result  | the failed WorkerCall (unclassified)  |
# |    | whose payload the Worker refuses              | carries the result's call_facts()     |
#
# Before the change: C1 fails for D69-AF-1, D69-AF-2, D69-S1-10 and D69-AG-2 and passes for every
# other cell; C2 and C3 pass; T1 fails; T2 passes; N1 fails; F1, F2 and F4 fail in every cell; F3
# passes in every cell.
# END PREREGISTERED


# == C: the catalogues =============================================================================


def _catalogues():
    """Every catalogue under scripts/, as (module name, CATALOGUE), in name order."""
    names = sorted(Path(p).stem for p in glob.glob(str(ROOT / "scripts" / "mutations_*.py")))
    return [(name, importlib.import_module(f"scripts.{name}").CATALOGUE) for name in names]


def _entries():
    return [entry for _name, catalogue in _catalogues() for entry in catalogue]


def _counts(entry):
    """(edit number, path, occurrences, Edit.count) of each Edit of ``entry``, the way
    ``scripts/mutation_check.run`` meets them: an entry's later edit sees its earlier ones."""
    texts: dict[str, str] = {}
    counted = []
    for number, edit in enumerate(entry.edits, 1):
        if edit.path not in texts:
            path = ROOT / edit.path
            texts[edit.path] = path.read_text() if path.exists() else ""
        counted.append((number, edit.path, texts[edit.path].count(edit.old), edit.count))
        texts[edit.path] = texts[edit.path].replace(edit.old, edit.new)
    return counted


def _stale(entry) -> bool:
    return any(found != wanted for _n, _p, found, wanted in _counts(entry))


def _left_out_as_stale(entry) -> bool:
    return entry.id in KNOWN_STALE


def _checked():
    return [entry for entry in _entries()
            if entry.retired is None and entry.edits and not _left_out_as_stale(entry)]


@pytest.mark.parametrize("entry", _checked(), ids=lambda entry: entry.id)
def test_C1_every_anchor_occurs_as_often_as_its_edit_says(entry):
    wrong = [(n, path, found, wanted) for n, path, found, wanted in _counts(entry)
             if found != wanted]
    assert wrong == [], f"{entry.id}: (edit, file, occurrences, Edit.count) {wrong}"


def test_C2_the_mutations_left_out_as_stale_are_the_fourteen_and_still_stale():
    with_edits = [entry for entry in _entries() if entry.retired is None and entry.edits]
    left_out = sorted(entry.id for entry in with_edits if _left_out_as_stale(entry))
    assert len(set(KNOWN_STALE)) == len(KNOWN_STALE) == 14
    assert left_out == sorted(KNOWN_STALE)
    assert [entry.id for entry in with_edits if entry.id in KNOWN_STALE and not _stale(entry)] == []


def test_C3_the_mutations_with_no_edit_are_the_listed_ones():
    no_edit = [entry for entry in _entries() if not entry.edits]
    assert sorted(entry.id for entry in no_edit) == sorted(NO_EDIT)
    assert len(set(NO_EDIT)) == len(NO_EDIT) == 60
    by_id = {entry.id: entry for entry in _entries()}
    assert [i for i in NO_EDIT if by_id[i].edits] == []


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
