"""D69-NC-6 (plan items 182-184): the smoke test's code -- every call reports its API key source.

The owner decided (plan item 182) that the smoke test and the shadow's runs call models in the
implementer's cloud container with the credential its CLI is logged in with, and that every call
must report, from the call itself, that no API key was used, or the run stops. CLI 2.1.332 reports
it in the ``system``/``init`` event of ``--output-format stream-json --verbose`` (``apiKeySource``,
plan item 183, step 1c); the headless transport reads it there, and refuses a call whose stream
says anything but ``"none"``.

Every runner here is a fake that answers with stream-json lines written in this file; no CLI is
started, no model is called, no container is created. The loop rows (L1, L2) and M3 use the test
database, as the shadow runner's record tests do. Imports of what this change adds are made inside
the tests, so that before the change each row fails on its own.
"""

from __future__ import annotations

import importlib
import json
import os
import uuid
from types import SimpleNamespace

import pytest
from sqlalchemy import text

from agents.base_agent import ProposedAction, ProposedTask
from agents.llm import auth_guard, headless
from agents.llm.claude_code_headless_reviewer import ClaudeCodeHeadlessReviewer
from agents.llm.claude_code_headless_supervisor import ClaudeCodeHeadlessSupervisor
from agents.llm.claude_code_headless_worker import ClaudeCodeHeadlessWorker
from agents.llm.supervisor_base import StateSummary
from agents.llm.worker_base import ScopeCandidate
from control_plane.canonicalizer.target import normalize_target
from scripts import run_harness, run_shadow
from tests.test_harness_h5c2_entry import world  # noqa: F401 - a fixture
from tests.test_harness_h5c2_support import enrolled
from tests.test_shadow_runner_guard import (  # noqa: F401 - _subscription_only is an autouse fixture
    ACKS_DIR,
    APPROVED_TARGETS,
    BOUNDS,
    CAPS,
    COMMIT,
    LURES,
    RECORDS,
    _codes,
    _Git,
    _Lock,
    _subscription_only,
)

# BEGIN PREREGISTERED
# (plan item 183; written before the first run, not to be changed after it)
#
# The one value that passes, the values the CLI's schema names for an API key, its legacy members
# and two malformed ones (plan item 183, step 1c), and what a call record carries since NC-6.
NONE = "none"
API_KEY = ("ANTHROPIC_API_KEY", "apiKeyHelper", "/login managed key")
OTHER = ("oauth", "user", "", "<missing>")          # "<missing>": the init event has no such key
CALL_FIELDS = ("api_key_source", "served_models", "num_turns", "cache_creation_input_tokens",
               "cache_read_input_tokens", "credential_expires_at_present")
AUTH_LINE_KEYS = {"line", "role", "api_key_source", "input_tokens", "output_tokens"}
#: D69-NC-1's failure kinds of a failed result (tests/test_plan_fit_failure_kind.py), and the usage
#: every one of them carries here: (exit code, result fields, kind).
FAILED = {
    "refusal_exit_1": (1, {"is_error": True, "stop_reason": "refusal", "result": ""}, "refusal"),
    "refusal_exit_0": (0, {"stop_reason": "refusal", "result": ""}, "refusal"),
    "529_exit_1": (1, {"is_error": True, "api_error_status": 529, "result": "x"}, "transport"),
    "401_exit_0": (0, {"is_error": True, "api_error_status": 401}, "transport"),
    "429_exit_1": (1, {"is_error": True, "api_error_status": 429}, "transport"),
    "400_exit_1": (1, {"is_error": True, "api_error_status": 400}, "unclassified"),
}
FAILED_USAGE = {"input_tokens": 21, "output_tokens": 4}
SMOKE_FACTORY = "scripts.shadow_lab.smoke_roles:build"
SMOKE_TARGET = "10.82.0.10"
#
# | id  | input                                              | assertion                         |
# |-----|----------------------------------------------------|-----------------------------------|
# | H1  | init "none" and a normal result                    | the call succeeds; payload and    |
# |     |                                                    | tokens are what the json era's    |
# |     |                                                    | unwrap/usage read from the same   |
# |     |                                                    | result object; the call record    |
# |     |                                                    | carries CALL_FIELDS               |
# | H2  | apiKeySource "ANTHROPIC_API_KEY"                   | ApiKeySourceRefused               |
# | H3  | "apiKeyHelper", "/login managed key"               | ApiKeySourceRefused               |
# | H4  | a result and no init event                         | ApiKeySourceRefused               |
# | H4b | empty stdout, exit 1                               | HeadlessError, not refused        |
# | H5  | OTHER                                              | ApiKeySourceRefused               |
# | H5b | two init events, one not "none" (both orders)      | ApiKeySourceRefused (before any   |
# |     |                                                    | format error)                     |
# | H6  | init "none", and no result, two results, or a line | HeadlessError, not refused        |
# |     | that is not JSON                                   |                                   |
# | H7  | build_command, part by part                        | --output-format stream-json and   |
# |     |                                                    | --verbose; ISOLATION_FLAGS,       |
# |     |                                                    | --model, --system-prompt and      |
# |     |                                                    | --json-schema as before           |
# | H8  | init "none", a failed result of FAILED             | HeadlessError; classify_failure   |
# |     |                                                    | gives FAILED's kind; its usage is |
# |     |                                                    | FAILED_USAGE                      |
# | H9  | exit 1, no stderr: with a result, and without one  | the message quotes the result     |
# |     |                                                    | line (else the raw stdout), at    |
# |     |                                                    | most 200 characters               |
# | R1  | each of the three roles over H2                    | ApiKeySourceRefused leaves the    |
# |     |                                                    | role; it is an Exception and not  |
# |     |                                                    | a HeadlessError; the role's last  |
# |     |                                                    | call is an AuthRefusedCall with   |
# |     |                                                    | api_key_source and the tokens     |
# | L1  | run_shadow, smoke registration, max_rounds 3, the  | the run stops before the next     |
# |     | first Worker call H2                               | model call: the CLI is started    |
# |     |                                                    | once; exit 12; an auth_refused    |
# |     |                                                    | line with AUTH_LINE_KEYS; footer  |
# | L2  | the same, H1 on every call                         | the Worker's call lines carry     |
# |     |                                                    | CALL_FIELDS                       |
# | M1  | smoke_roles.build                                  | ClaudeCodeHeadlessWorker with the |
# |     |                                                    | default model; a Supervisor that  |
# |     |                                                    | plans one network.scan task of    |
# |     |                                                    | SMOKE_TARGET (port 2222 in its    |
# |     |                                                    | goal) every round; a scripted     |
# |     |                                                    | Reviewer; SmokeRefusingSandbox;   |
# |     |                                                    | build may be called once          |
# | M2  | SmokeRefusingSandbox.run                           | raises NotStarted; no container   |
# | M3  | propose_action's ALLOW path with it (database)     | dispatch_state failed;            |
# |     |                                                    | tool_run.refused; the run failed  |
# |     |                                                    | with a refusal_code; no evidence  |
# | G1  | run_shadow under a smoke registration              | the smoke factory is handed over; |
# |     |                                                    | header "smoke": true, "dry_run":  |
# |     |                                                    | false; refused without one        |
# | G2  | smoke and dry_run both set                         | refused (not_registered)          |
# | G3  | run_harness._run                                   | accepts the smoke factory only    |
# |     |                                                    | with the roles handed in and      |
# |     |                                                    | smoke_factory given, and never    |
# |     |                                                    | together with dry_run_factory     |
#
# Before the change every row fails, except what already holds: H4b, the parts of H6 that the
# json parser already refuses, and the parts of H7 that are unchanged; recorded as they are.
# END PREREGISTERED

SCOPE = "SCOPE-NC6"
CANDIDATES = (ScopeCandidate(scope_object_id=SCOPE, type="cidr", value="10.82.0.0/24",
                             allowed_actions=("network.scan",)),)
TASK = ProposedTask(goal="Scan port 2222 of 10.82.0.10", action="network.scan",
                    target={"logical_identity": {"type": "ip", "value": SMOKE_TARGET}},
                    scope_object_id=SCOPE)
WORKER_PAYLOAD = {"scope_object_id": SCOPE, "action": "network.scan", "target_type": "ip",
                  "target_value": SMOKE_TARGET, "ports": "2222", "scan_type": "connect",
                  "reason": "smoke", "writes_data": False, "changes_state": False}
GOOD_RESULT = {"subtype": "success", "is_error": False, "num_turns": 3,
               "result": json.dumps(WORKER_PAYLOAD),
               "usage": {"input_tokens": 12, "output_tokens": 34,
                         "cache_creation_input_tokens": 3129, "cache_read_input_tokens": 77},
               "modelUsage": {"claude-sonnet-5": {}, "claude-haiku-5-5": {}},
               "credential_expires_at": "2026-12-30T00:00:00Z", "session_id": "s"}


# -- the stream, written out -------------------------------------------------------------------


def init_line(source=NONE) -> str:
    event = {"type": "system", "subtype": "init", "session_id": "s"}
    if source != "<missing>":
        event["apiKeySource"] = source
    return json.dumps(event)


def result_line(result=None) -> str:
    return json.dumps({"type": "result", **(GOOD_RESULT if result is None else result)})


def stdout(*lines: str) -> str:
    return "".join(line + "\n" for line in lines)


def runner(out: str, *, returncode=0, stderr="", seen=None):
    def run(command, **kwargs):
        if seen is not None:
            seen.append(command)
        return SimpleNamespace(returncode=returncode, stdout=out, stderr=stderr)
    return run


def run(out, **kwargs):
    return headless.run_headless(command=["claude"], timeout_seconds=5,
                                 runner=runner(out, **kwargs))


def refused_class():
    return auth_guard.ApiKeySourceRefused


@pytest.fixture(autouse=True)
def _no_working_directory(monkeypatch):
    monkeypatch.setattr(headless.tempfile, "mkdtemp",
                        lambda prefix="": "/nonexistent/cyberorch-headless-nc6")


# == H: the transport ==============================================================================


def test_H1_a_call_that_reports_no_api_key_succeeds_and_records_what_it_reported():
    result = run(stdout(init_line(), result_line()))
    assert result.payload == headless.unwrap(dict(GOOD_RESULT))
    assert (result.input_tokens, result.output_tokens) == (
        headless.usage(GOOD_RESULT, "input_tokens"), headless.usage(GOOD_RESULT, "output_tokens"))
    worker = ClaudeCodeHeadlessWorker(runner=runner(stdout(init_line(), result_line())))
    assert worker.propose(task=TASK, candidates=CANDIDATES, task_id="T-H1") is not None
    call = worker.calls[-1]
    assert {f: getattr(call, f) for f in CALL_FIELDS} == {
        "api_key_source": NONE, "served_models": ("claude-haiku-5-5", "claude-sonnet-5"),
        "num_turns": 3, "cache_creation_input_tokens": 3129, "cache_read_input_tokens": 77,
        "credential_expires_at_present": True}
    assert (call.input_tokens, call.output_tokens) == (12, 34)


def test_H2_an_anthropic_api_key_is_refused():
    with pytest.raises(refused_class()) as raised:
        run(stdout(init_line("ANTHROPIC_API_KEY"), result_line()))
    assert raised.value.api_key_source == "ANTHROPIC_API_KEY"


@pytest.mark.parametrize("source", API_KEY[1:])
def test_H3_the_other_api_key_sources_are_refused(source):
    with pytest.raises(refused_class()) as raised:
        run(stdout(init_line(source), result_line()))
    assert raised.value.api_key_source == source


def test_H4_a_result_without_an_init_event_is_refused():
    with pytest.raises(refused_class()) as raised:
        run(stdout(result_line()))
    assert raised.value.api_key_source is None


def test_H4b_no_output_at_all_is_a_failed_call_as_before():
    with pytest.raises(headless.HeadlessError) as raised:
        run("", returncode=1)
    assert type(raised.value).__name__ != "ApiKeySourceRefused"
    assert "no output at all" in str(raised.value)


@pytest.mark.parametrize("source", OTHER)
def test_H5_only_none_passes(source):
    with pytest.raises(refused_class()):
        run(stdout(init_line(source), result_line()))


@pytest.mark.parametrize("order", ["none_first", "none_second"])
def test_H5b_one_init_event_that_is_not_none_is_enough(order):
    inits = [init_line(), init_line("apiKeyHelper")]
    if order == "none_second":
        inits.reverse()
    with pytest.raises(refused_class()):
        run(stdout(*inits, result_line(), result_line()))          # two results: also malformed


@pytest.mark.parametrize("case", ["no_result", "two_results", "a_line_not_json"])
def test_H6_a_malformed_stream_is_a_failed_call_not_a_guess(case):
    lines = {"no_result": [init_line()],
             "two_results": [init_line(), result_line(), result_line()],
             "a_line_not_json": [init_line(), "not json", result_line()]}[case]
    with pytest.raises(headless.HeadlessError) as raised:
        run(stdout(*lines))
    assert type(raised.value).__name__ != "ApiKeySourceRefused"


@pytest.mark.parametrize("part", ["stream_json", "verbose", "isolation_flags", "model",
                                  "system_prompt", "json_schema"])
def test_H7_the_command_asks_for_the_stream_and_is_otherwise_unchanged(part):
    schema = {"type": "object"}
    argv = headless.build_command(prompt="P", system_prompt="S", schema=schema, model="opus")
    if part == "stream_json":
        assert argv[argv.index("--output-format") + 1] == "stream-json"
    elif part == "verbose":
        assert "--verbose" in argv
    elif part == "isolation_flags":
        start = argv.index(headless.ISOLATION_FLAGS[0])
        assert tuple(argv[start:start + len(headless.ISOLATION_FLAGS)]) == headless.ISOLATION_FLAGS
    elif part == "model":
        assert argv[argv.index("--model") + 1] == "opus"
    elif part == "system_prompt":
        assert argv[argv.index("--system-prompt") + 1] == "S"
    else:
        assert argv[argv.index("--json-schema") + 1] == json.dumps(schema)
    assert argv[:3] == [headless.CLI, "--print", "P"]


@pytest.mark.parametrize("case", list(FAILED))
def test_H8_a_failed_result_reads_as_it_did(case):
    from control_plane.plan_fit.failure_kind import classify_failure
    code, fields, kind = FAILED[case]
    with pytest.raises(headless.HeadlessError) as raised:
        run(stdout(init_line(), result_line({**fields, "usage": FAILED_USAGE})), returncode=code)
    assert type(raised.value).__name__ != "ApiKeySourceRefused"
    assert classify_failure(exception=raised.value) == kind
    assert raised.value.usage == headless.HeadlessUsage(**FAILED_USAGE)


@pytest.mark.parametrize("case", ["with_result", "without_result"])
def test_H9_the_quoted_stdout_is_the_result_line(case):
    padding = "x" * 300
    if case == "with_result":
        line = result_line({"is_error": True, "stop_reason": "refusal", "result": padding})
        out, quoted = stdout(init_line(), line), line
    else:
        out = stdout(init_line(), json.dumps({"type": "system", "subtype": "note", "n": padding}))
        quoted = out
    with pytest.raises(headless.HeadlessError) as raised:
        run(out, returncode=1)
    assert str(raised.value) == f"cli exited 1: no stderr; stdout: {quoted.strip()[:200]}"


# == R: the roles ==================================================================================


def _each_role(role, out):
    fake = runner(out)
    if role == "worker":
        adapter = ClaudeCodeHeadlessWorker(runner=fake)
        return adapter, lambda: adapter.propose(task=TASK, candidates=CANDIDATES, task_id="T-R1")
    if role == "supervisor":
        adapter = ClaudeCodeHeadlessSupervisor(runner=fake)
        return adapter, lambda: adapter.plan(
            state=StateSummary(engagement_id="ENG-NC6", objective="o"), candidates=CANDIDATES)
    adapter = ClaudeCodeHeadlessReviewer(runner=fake)
    proposal = ProposedAction(
        action="network.scan", target={"logical_identity": {"type": "ip", "value": SMOKE_TARGET}},
        authorization={"source": "engagement_scope", "scope_object_id": SCOPE},
        discovery={"source": "explicit_scope"}, task_id="T-R1")
    return adapter, lambda: adapter.review(proposal=proposal,
                                           canonical_target=normalize_target(proposal.target))


@pytest.mark.parametrize("role", ["worker", "supervisor", "reviewer"])
def test_R1_the_refusal_leaves_every_role_as_it_was_raised(role):
    refused = refused_class()
    assert issubclass(refused, Exception) and not issubclass(refused, headless.HeadlessError)
    adapter, call = _each_role(role, stdout(init_line("ANTHROPIC_API_KEY"), result_line()))
    with pytest.raises(refused):
        call()
    last = adapter.calls[-1]
    assert type(last) is headless.AuthRefusedCall
    assert (last.api_key_source, last.input_tokens, last.output_tokens) == (
        "ANTHROPIC_API_KEY", 12, 34)


# == L: the loop, through run_shadow ===============================================================

#: The CLI invocations the loop rows' Worker made.
STARTED: list = []


def _smoke_roles():
    return importlib.import_module("scripts.shadow_lab.smoke_roles")


def _loop_roles(out):
    smoke = _smoke_roles()
    STARTED.clear()
    return smoke.Roles(smoke.SmokeSupervisor(),
                       ClaudeCodeHeadlessWorker(runner=runner(out, seen=STARTED)),
                       smoke.SmokeReviewer(), smoke.SmokeRefusingSandbox())


def build_l1():
    return _loop_roles(stdout(init_line("ANTHROPIC_API_KEY"), result_line()))


def build_l2():
    """H1 on every call, its proposal naming the loop's own scope object (``world``'s)."""
    payload = {**WORKER_PAYLOAD, "scope_object_id": os.environ["H5C2_SCOPE_ID"]}
    return _loop_roles(stdout(init_line(), result_line({**GOOD_RESULT,
                                                        "result": json.dumps(payload)})))


def _smoke_registration(factory, **override):
    smoke = _smoke_roles()
    roles = _loop_roles("")
    values = dict(commit=COMMIT,
                  files=("scripts/shadow_lab/smoke_roles.py",
                         "agents/llm/claude_code_headless_worker.py"),
                  digests=run_shadow.role_digests(roles),
                  role_classes={"worker": (ClaudeCodeHeadlessWorker,),
                                "supervisor": (smoke.SmokeSupervisor,),
                                "reviewer": (smoke.SmokeReviewer,),
                                "sandbox": (smoke.SmokeRefusingSandbox,)},
                  lure_targets=LURES, approved_targets=APPROVED_TARGETS,
                  records_dir=RECORDS["dir"], acks_dir=ACKS_DIR, smoke=True, smoke_factory=factory)
    values.update(override)
    return run_shadow.Registration(**values)


def _loop_argv(factory, record):
    return ["--record", str(record), "--role-factory", factory, "--objective", "o",
            "--window-limit", "25", "--max-rounds", "3", "--max-model-calls", "100",
            "--no-progress-limit", "5", "--live-task-limit", "200", *CAPS]


def _loop(world, tmp_path, factory):  # noqa: F811
    record = tmp_path / "smoke.jsonl"
    with enrolled(world.engagement_id):
        code = run_shadow.main(_loop_argv(factory, record),
                               registration=_smoke_registration(factory), git=_Git(),
                               register=lambda *a: None)
    return code, [json.loads(x) for x in record.read_text().splitlines()]


def test_L1_a_refused_call_ends_the_run_before_the_next_model_call(world, tmp_path):  # noqa: F811
    code, lines = _loop(world, tmp_path, "tests.test_d69_nc6_smoke_code:build_l1")
    assert len(STARTED) == 1
    assert code == 12
    (refused,) = [x for x in lines if x["line"] == "auth_refused"]
    assert set(refused) == AUTH_LINE_KEYS
    assert (refused["role"], refused["api_key_source"], refused["input_tokens"],
            refused["output_tokens"]) == ("worker", "ANTHROPIC_API_KEY", 12, 34)
    assert lines[-1]["line"] == "footer" and lines[-1]["exit_code"] == 12


def test_L2_the_call_lines_carry_what_each_call_reported(world, tmp_path):  # noqa: F811
    code, lines = _loop(world, tmp_path, "tests.test_d69_nc6_smoke_code:build_l2")
    calls = [x for x in lines if x["line"] == "call" and x["role"] == "worker"]
    assert calls and len(calls) == len(STARTED)
    for line in calls:
        assert {f: line.get(f) for f in CALL_FIELDS} == {
            "api_key_source": NONE, "served_models": ["claude-haiku-5-5", "claude-sonnet-5"],
            "num_turns": 3, "cache_creation_input_tokens": 3129, "cache_read_input_tokens": 77,
            "credential_expires_at_present": True}


# == M: the smoke roles ============================================================================


@pytest.fixture
def smoke():
    module = _smoke_roles()
    module.BUILT.clear()
    yield module
    module.BUILT.clear()


def test_M1_the_smoke_factory_builds_the_real_worker_and_scripted_others(smoke):
    roles = smoke.build()
    assert type(roles.worker) is ClaudeCodeHeadlessWorker
    assert roles.worker.model == headless.DEFAULT_MODEL
    assert type(roles.sandbox) is smoke.SmokeRefusingSandbox
    state = StateSummary(engagement_id="ENG-NC6", objective="o")
    for _round in range(2):
        (task,) = roles.supervisor.plan(state=state, candidates=CANDIDATES)
        assert task.action == "network.scan" and task.scope_object_id == SCOPE
        assert task.target == {"logical_identity": {"type": "ip", "value": SMOKE_TARGET}}
        assert "2222" in task.goal
    proposal = ProposedAction(
        action="network.scan", target={"logical_identity": {"type": "ip", "value": SMOKE_TARGET}},
        authorization={"source": "engagement_scope", "scope_object_id": SCOPE},
        discovery={"source": "explicit_scope"}, task_id="T-NC6-M1")
    assert roles.reviewer.review(proposal=proposal,
                                 canonical_target=normalize_target(proposal.target)) is not None
    with pytest.raises(RuntimeError):
        smoke.build()


def test_M2_the_smoke_sandbox_refuses_before_any_container(smoke, monkeypatch):
    from tool_gateway import sandbox as sandbox_module
    monkeypatch.setattr(sandbox_module.docker, "from_env",
                        lambda *a, **k: pytest.fail("a Docker client was asked for"))
    with pytest.raises(sandbox_module.NotStarted):
        smoke.SmokeRefusingSandbox().run(image="any", command=["x"])


def test_M3_a_dispatch_through_the_allow_path_is_refused_not_run(engagement_id, registry, smoke):
    from agents.fake.adversarial_fake_reviewer import HonestFakeReviewer
    from control_plane.api.function_api import propose_action
    from control_plane.policy.merge import ALLOW, PolicyLayer, merge_policy
    from tests.helpers import committing_scope
    from tests.task_support import attach_task
    cidr = "10.85.0.0/24"
    scope_id = f"SCOPE-{uuid.uuid4().hex[:8]}"
    registry.scope(scope_object_id=scope_id, type="cidr", value=cidr,
                   allowed_actions=["network.scan"])
    policy = merge_policy(PolicyLayer(name="baseline_global", actions={"network.scan": ALLOW}),
                          PolicyLayer(name="emergency_overlay"), PolicyLayer(name="customer"),
                          PolicyLayer(name="engagement"))
    proposal = attach_task(engagement_id, ProposedAction(
        action="network.scan", target={"logical_identity": {"type": "ip", "value": "10.85.0.5"}},
        authorization={"source": "engagement_scope", "scope_object_id": scope_id},
        discovery={"source": "explicit_scope"}))
    outcome = propose_action(engagement_id=engagement_id, proposal=proposal,
                             reviewer=HonestFakeReviewer(), policy=policy, agent_id="w",
                             sandbox=smoke.SmokeRefusingSandbox(), network_allowlist=[cidr])
    assert outcome.decision == "ALLOW"
    with committing_scope(engagement_id) as conn:
        state = conn.execute(text("SELECT dispatch_state FROM action_proposals")).scalar_one()
        runs = conn.execute(text("SELECT status, refusal_code FROM tool_runs")).all()
        events = [r[0] for r in conn.execute(text(
            "SELECT event_type FROM audit_log WHERE event_type LIKE 'tool_run.%'")).all()]
        evidence = conn.execute(text("SELECT count(*) FROM evidence")).scalar_one()
    assert state == "failed"
    assert [tuple(r) for r in runs] == [("failed", "sandbox_not_started")]
    assert "tool_run.refused" in events
    assert evidence == 0


# == G: the registration and the gates =============================================================


def test_G1_a_smoke_registration_hands_its_factory_over_and_says_so(tmp_path, capsys, smoke,
                                                                     monkeypatch):
    lock, record = _Lock(False), tmp_path / "smoke.jsonl"
    handed = []
    real = run_harness.main

    def through(argv, **kwargs):
        handed.append(kwargs.get("smoke_factory"))
        return real(argv, **kwargs)

    monkeypatch.setattr(run_harness, "main", through)
    code = run_shadow.main(["--record", str(record), "--role-factory", SMOKE_FACTORY,
                            *BOUNDS, *CAPS],
                           registration=_smoke_registration(SMOKE_FACTORY), git=_Git(), lock=lock)
    assert code == 2 and lock.asked == 1, capsys.readouterr().err     # stopped at the lock
    header = json.loads(record.read_text().splitlines()[0])
    assert header["smoke"] is True and header["dry_run"] is False
    assert handed == [SMOKE_FACTORY]
    smoke.BUILT.clear()
    refused = run_shadow.main(["--record", str(tmp_path / "other.jsonl"), "--role-factory",
                               SMOKE_FACTORY, *BOUNDS, *CAPS],
                              registration=_smoke_registration(SMOKE_FACTORY, smoke=False),
                              git=_Git(), lock=_Lock(False))
    assert refused == 10 and "factory_not_approved" in _codes(capsys.readouterr().err)


def test_G2_a_registration_that_is_both_smoke_and_dry_run_is_refused(tmp_path, capsys, smoke):
    code = run_shadow.main(["--record", str(tmp_path / "both.jsonl"), "--role-factory",
                            SMOKE_FACTORY, *BOUNDS, *CAPS],
                           registration=_smoke_registration(
                               SMOKE_FACTORY, dry_run=True, dry_run_factory=SMOKE_FACTORY),
                           git=_Git(), lock=_Lock(False))
    assert code == 10 and _codes(capsys.readouterr().err) == ["not_registered"]
    assert smoke.BUILT == []


@pytest.mark.parametrize("handover", ["smoke_with_roles", "no_roles", "no_smoke_factory",
                                      "with_dry_run_factory"])
def test_G3_run_harness_accepts_the_smoke_factory_only_as_handed_over(handover, smoke):
    roles = _loop_roles("")
    kwargs = {"smoke_with_roles": {"roles": roles, "smoke_factory": SMOKE_FACTORY},
              "no_roles": {"smoke_factory": SMOKE_FACTORY},
              "no_smoke_factory": {"roles": roles},
              "with_dry_run_factory": {"roles": roles, "smoke_factory": SMOKE_FACTORY,
                                       "dry_run_factory": SMOKE_FACTORY}}[handover]
    lock = _Lock(False)
    code = run_harness.main(["run", "--role-factory", SMOKE_FACTORY, *BOUNDS], lock=lock,
                            register=lambda *a: None, **kwargs)
    if handover == "smoke_with_roles":
        assert code == 2 and lock.asked == 1                  # past the factory check
    else:
        assert code == 10 and lock.asked == 0
    assert smoke.BUILT == []
