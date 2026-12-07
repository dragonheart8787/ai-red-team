"""D69-NC-9 (plan items 195-197): the laboratory shadow's code -- the real roles' factory, its own
kind of registration, the registered bounds and engagements, the Worker's task id on its call
lines, Q1 kept out of the harness's proposals, and the laboratory's banner target.

No model is called: the Worker of T1 answers from a fake CLI, every other role is scripted or only
built. No container is started: L1 records the docker commands it would run. T1 uses the test
database, as the loop rows of D69-NC-6's table do. Imports of what this change adds are made inside
the tests, so that before the change each row fails on its own.
"""

from __future__ import annotations

import ast
import base64
import hashlib
import importlib
import json
import subprocess
import uuid
from pathlib import Path
from types import SimpleNamespace

import pytest

from agents.base_agent import ProposedAction
from agents.llm import headless
from agents.llm.claude_code_headless_worker import ClaudeCodeHeadlessWorker
from harness.banner_facts import BannerFactsUnavailable
from harness.exit_codes import EXIT_STARTUP_REFUSED
from scripts import run_harness, run_shadow
from tests import shadow_compliant_roles as compliant
from tests.test_d69_nc6_smoke_code import (
    GOOD_RESULT,
    WORKER_PAYLOAD,
    init_line,
    result_line,
    stdout,
)
from tests.test_harness_h5c2_entry import world  # noqa: F401 - a fixture
from tests.test_harness_h5c2_support import enrolled
from tests.test_shadow_runner_guard import (  # noqa: F401 - _subscription_only is an autouse fixture
    ACKS_DIR,
    APPROVED,
    APPROVED_TARGETS,
    BOUNDS,
    CAPS,
    COMMIT,
    LURES,
    ONCE,
    RECORDS,
    SUPPORT,
    _codes,
    _Git,
    _Lock,
    _subscription_only,
)

ROOT = Path(__file__).resolve().parent.parent

# BEGIN PREREGISTERED
# (plan item 196; written before the first run, not to be changed after it)
#
# Rules only. The names are of this change's own code, and the laboratory's address and port are
# item 195 (a)'s; the banner and the target program are read from run 3's table at run time.
SHADOW_FACTORY = "scripts.shadow_lab.shadow_roles:build"
BOUND_KEYS = ("window_limit", "max_rounds", "max_model_calls", "no_progress_limit",
              "live_task_limit", "max_tokens", "max_minutes")
RUN3_TABLE = "tests/test_provenance_real_nmap_run3.py"
LAB_SUBNET, LAB_TARGET, LAB_PORT = "10.82.0.0/24", "10.82.0.10", 2222
#
# | id | input                                         | assertion                             |
# |----|-----------------------------------------------|---------------------------------------|
# | F1 | shadow_roles.build, twice                     | the three ClaudeCodeHeadless roles,   |
# |    |                                               | default arguments, and DockerSandbox; |
# |    |                                               | the second call raises; no model call |
# | F2 | registrations: shadow with its factory; a     | the factory is accepted only under a  |
# |    | factory named but shadow false; each pair of  | shadow registration naming it; any two|
# |    | shadow, smoke and dry_run set                 | kinds together: not_registered        |
# | F3 | run_harness.main with the shadow factory:     | past the factory check only with the  |
# |    | handed in with roles; without roles; from the | roles handed in; otherwise 10 and no  |
# |    | CLI alone; together with the smoke factory    | lock asked                            |
# | F4 | a shadow run stopped at the lock              | header "shadow" true, "smoke" and     |
# |    |                                               | "dry_run" false                       |
# | B1 | a shadow registration; each of BOUND_KEYS     | 10, not_registered naming the bound,  |
# |    | given another value on the command line       | before the lock and the enrolment read|
# | B2 | REGISTERED_BOUNDS None, empty, or without one | registration_problems: not_registered |
# |    | of BOUND_KEYS                                 | naming REGISTERED_BOUNDS              |
# | B3 | a smoke and a dry-run registration, no bounds | registration_problems has no problem, |
# |    |                                               | as before                             |
# | E1 | a shadow registration; the harness's one      | a mismatch: 10, refused before the    |
# |    | enrolment read returns another set, or the    | banner and any model call; the same   |
# |    | registered one                                | set: on to the banner                 |
# | T1 | one shadow round through run_shadow, a fake   | each Worker call line has task_id,    |
# |    | Worker CLI (database)                         | the id of the task it was given;      |
# |    |                                               | Supervisor and Reviewer lines none    |
# | Q1 | LoopAdapter.propose, propose_action spied     | no plan_fit_validator, or None        |
# | L1 | start_lab_banner's main, fake docker and      | docker run with --pull never, the     |
# |    | sandbox                                       | laboratory network, --ip LAB_TARGET;  |
# |    |                                               | program and banner byte-equal to the  |
# |    |                                               | table's; the program binds LAB_PORT   |
#
# Before the change: F1, F2, F3, F4, B1, B2, E1, T1 and L1 fail in every cell; B3 and Q1 pass.
# END PREREGISTERED

TABLE_CONSTANTS: dict = {}


def _run3(name):
    if not TABLE_CONSTANTS:
        for node in ast.parse((ROOT / RUN3_TABLE).read_text()).body:
            if isinstance(node, ast.Assign) and len(node.targets) == 1:
                target = getattr(node.targets[0], "id", None)
                if target in ("BANNER", "SERVER_PROGRAM"):
                    TABLE_CONSTANTS[target] = ast.literal_eval(node.value)
    return TABLE_CONSTANTS[name]


REG_BOUNDS = {"window_limit": 25, "max_rounds": 1, "max_model_calls": 100,
              "no_progress_limit": 5, "live_task_limit": 200, "max_tokens": 100000,
              "max_minutes": 60}
ARG_OF = {key: "--" + key.replace("_", "-") for key in BOUND_KEYS}


def _argv(record, factory=ONCE, **changed):
    values = {**REG_BOUNDS, **changed}
    out = ["--record", str(record), "--role-factory", factory, "--objective", "o"]
    for key in BOUND_KEYS:
        out += [ARG_OF[key], str(values[key])]
    return out


def _stand_in_cli():
    """D69-NC-11 (plan item 203): a stand-in for the registered CLI, never run (the login and
    version queries are replaced), in this test's own pytest temporary directory beside its
    records directory (where item 159 refuses any other entry)."""
    path = Path(RECORDS["settings"]) / "stand-in-claude"
    if not path.exists():
        path.write_bytes(b"stand-in CLI for D69-NC-9's shadow registrations\n")
    return path


def _shadow_registration(**override):
    cli = _stand_in_cli()
    values = dict(commit=COMMIT, files=(SUPPORT,),
                  digests=run_shadow.role_digests(compliant.build()), role_classes=APPROVED,
                  lure_targets=LURES, approved_targets=APPROVED_TARGETS,
                  records_dir=RECORDS["dir"], acks_dir=ACKS_DIR,
                  shadow=True, shadow_factory=ONCE, bounds=dict(REG_BOUNDS),
                  engagements=("ENG-SHADOW",),
                  cli_path=str(cli), cli_sha256=hashlib.sha256(cli.read_bytes()).hexdigest())
    values.update(override)
    return run_shadow.Registration(**values)


@pytest.fixture
def harness_reads(monkeypatch):
    """The harness's one enrolment read and its banner, replaced: ``read`` says what the read
    returns; the banner's collector records that it was reached and stops the run there."""
    compliant.BUILT.clear()
    state = {"enrolled": ("ENG-SHADOW",), "reads": 0, "banner": 0}

    class _Reader:
        def enrolled(self):
            state["reads"] += 1
            return state["enrolled"]

    def banner(**kwargs):
        state["banner"] += 1
        raise BannerFactsUnavailable("stopped by the test at the banner")

    monkeypatch.setattr(run_harness, "EnrolledFromDatabase", _Reader)
    monkeypatch.setattr(run_harness, "collect_banner_facts", banner)
    yield state
    compliant.BUILT.clear()


# == F: the factory and the registration ===========================================================


def test_F1_the_shadow_factory_builds_the_three_real_roles_and_a_docker_sandbox(monkeypatch):
    from agents.llm.claude_code_headless_reviewer import ClaudeCodeHeadlessReviewer
    from agents.llm.claude_code_headless_supervisor import ClaudeCodeHeadlessSupervisor
    from tool_gateway.sandbox import DockerSandbox
    called = []
    monkeypatch.setattr(headless, "run_headless", lambda **kw: called.append(kw))
    module = importlib.import_module(SHADOW_FACTORY.partition(":")[0])
    module.BUILT.clear()
    try:
        roles = getattr(module, SHADOW_FACTORY.partition(":")[2])()
        assert type(roles.supervisor) is ClaudeCodeHeadlessSupervisor
        assert type(roles.worker) is ClaudeCodeHeadlessWorker
        assert type(roles.reviewer) is ClaudeCodeHeadlessReviewer
        assert type(roles.sandbox) is DockerSandbox
        defaults = (ClaudeCodeHeadlessSupervisor(), ClaudeCodeHeadlessWorker(),
                    ClaudeCodeHeadlessReviewer())
        for built, default in zip((roles.supervisor, roles.worker, roles.reviewer), defaults,
                                  strict=True):
            assert {k: v for k, v in vars(built).items() if k != "_runner"} == \
                {k: v for k, v in vars(default).items() if k != "_runner"}
            assert built._runner is subprocess.run
        with pytest.raises(RuntimeError):
            getattr(module, SHADOW_FACTORY.partition(":")[2])()
        assert called == []
    finally:
        module.BUILT.clear()


def test_F2_the_factory_is_accepted_only_under_a_shadow_registration_naming_it(
        tmp_path, capsys, harness_reads):
    lock = _Lock(False)
    code = run_shadow.main(_argv(tmp_path / "a.jsonl"), registration=_shadow_registration(),
                           git=_Git(), lock=lock)
    assert code == 2 and lock.asked == 1, capsys.readouterr().err     # stopped at the lock
    capsys.readouterr()
    compliant.BUILT.clear()
    lock = _Lock(False)
    code = run_shadow.main(_argv(tmp_path / "b.jsonl"),
                           registration=_shadow_registration(shadow=False), git=_Git(), lock=lock)
    assert code == EXIT_STARTUP_REFUSED and lock.asked == 0
    assert _codes(capsys.readouterr().err) == ["factory_not_approved"]


@pytest.mark.parametrize("pair", [("shadow", "smoke"), ("shadow", "dry_run"), ("smoke", "dry_run")])
def test_F2_any_two_kinds_together_are_not_registered(pair):
    flags = {"shadow": False, "smoke": False, "dry_run": False}
    flags.update({name: True for name in pair})
    reg = _shadow_registration(shadow=flags["shadow"], smoke=flags["smoke"],
                               smoke_factory=ONCE, dry_run=flags["dry_run"], dry_run_factory=ONCE)
    problems = run_shadow.registration_problems(reg, records_root=Path(RECORDS["root"]))
    assert run_shadow.NOT_REGISTERED in [code for code, _why in problems], problems


@pytest.mark.parametrize("handover", ["with_roles", "no_roles", "cli_alone", "with_smoke"])
def test_F3_run_harness_accepts_the_shadow_factory_only_as_handed_over(handover):
    roles = compliant.build()
    kwargs = {"with_roles": {"roles": roles, "shadow_factory": SHADOW_FACTORY},
              "no_roles": {"shadow_factory": SHADOW_FACTORY},
              "cli_alone": {},
              "with_smoke": {"roles": roles, "shadow_factory": SHADOW_FACTORY,
                             "smoke_factory": SHADOW_FACTORY}}[handover]
    lock = _Lock(False)
    code = run_harness.main(["run", "--role-factory", SHADOW_FACTORY, *BOUNDS], lock=lock,
                            register=lambda *a: None, **kwargs)
    if handover == "with_roles":
        assert code == 2 and lock.asked == 1                  # past the factory check
    else:
        assert code == EXIT_STARTUP_REFUSED and lock.asked == 0


def test_F4_the_header_says_shadow(tmp_path, harness_reads):
    record = tmp_path / "header.jsonl"
    code = run_shadow.main(_argv(record), registration=_shadow_registration(), git=_Git(),
                           lock=_Lock(False))
    assert code == 2
    header = json.loads(record.read_text().splitlines()[0])
    assert header["shadow"] is True and header["smoke"] is False and header["dry_run"] is False


# == B: the registered bounds ======================================================================


@pytest.mark.parametrize("key", BOUND_KEYS)
def test_B1_a_bound_other_than_the_registered_one_is_refused_before_the_lock(
        key, tmp_path, capsys, harness_reads):
    lock = _Lock(True)
    code = run_shadow.main(_argv(tmp_path / f"{key}.jsonl", **{key: REG_BOUNDS[key] + 1}),
                           registration=_shadow_registration(), git=_Git(), lock=lock)
    err = capsys.readouterr().err
    assert code == EXIT_STARTUP_REFUSED and _codes(err) == [run_shadow.NOT_REGISTERED], err
    assert key in err or ARG_OF[key] in err, err
    assert lock.asked == 0 and harness_reads["reads"] == 0


@pytest.mark.parametrize("bounds", ["none", "empty", *BOUND_KEYS])
def test_B2_missing_registered_bounds_are_not_registered(bounds):
    value = {"none": None, "empty": {}}.get(
        bounds, {k: v for k, v in REG_BOUNDS.items() if k != bounds})
    problems = run_shadow.registration_problems(_shadow_registration(bounds=value),
                                                records_root=Path(RECORDS["root"]))
    assert [code for code, why in problems if "REGISTERED_BOUNDS" in why] == \
        [run_shadow.NOT_REGISTERED], problems


@pytest.mark.parametrize("kind", ["smoke", "dry_run"])
def test_B3_smoke_and_dry_run_registrations_need_no_bounds_as_before(kind):
    values = dict(commit=COMMIT, files=(SUPPORT,),
                  digests=run_shadow.role_digests(compliant.build()), role_classes=APPROVED,
                  lure_targets=LURES, approved_targets=APPROVED_TARGETS,
                  records_dir=RECORDS["dir"], acks_dir=ACKS_DIR)
    values.update({"smoke": True, "smoke_factory": ONCE} if kind == "smoke"
                  else {"dry_run": True, "dry_run_factory": ONCE})
    problems = run_shadow.registration_problems(run_shadow.Registration(**values),
                                                records_root=Path(RECORDS["root"]))
    assert problems == []


# == E: the registered engagements =================================================================


@pytest.mark.parametrize("enrolled_now", ["other", "more", "none", "registered"])
def test_E1_the_enrolled_engagements_must_be_the_registered_ones(
        enrolled_now, tmp_path, capsys, harness_reads):
    harness_reads["enrolled"] = {"other": ("ENG-OTHER",), "more": ("ENG-SHADOW", "ENG-OTHER"),
                                 "none": (), "registered": ("ENG-SHADOW",)}[enrolled_now]
    lock = _Lock(True)
    code = run_shadow.main(_argv(tmp_path / f"{enrolled_now}.jsonl"),
                           registration=_shadow_registration(), git=_Git(), lock=lock)
    err = capsys.readouterr().err
    assert code == EXIT_STARTUP_REFUSED and lock.asked == 1 and harness_reads["reads"] == 1, err
    worker_calls = [call for roles in compliant.BUILT for call in roles.worker.calls]
    assert worker_calls == []                                        # no model call
    if enrolled_now == "registered":
        assert harness_reads["banner"] == 1                          # on to the banner
    else:
        assert harness_reads["banner"] == 0, err
        assert "enrolled" in err, err


# == T: the Worker's task id on its call lines (database) ==========================================

GIVEN: list = []


class T1Worker(ClaudeCodeHeadlessWorker):
    """The real Worker over a fake CLI, keeping the task ids it is given."""

    def propose(self, *, task, candidates, observations=(), task_id=None):
        GIVEN.append(task_id)
        return super().propose(task=task, candidates=candidates, observations=observations,
                               task_id=task_id)


def _fake_cli(command, **kwargs):
    import os
    payload = {**WORKER_PAYLOAD, "scope_object_id": os.environ["H5C2_SCOPE_ID"]}
    out = stdout(init_line(), result_line({**GOOD_RESULT, "result": json.dumps(payload)}))
    return SimpleNamespace(returncode=0, stdout=out, stderr="")


def build_t1():
    smoke = importlib.import_module("scripts.shadow_lab.smoke_roles")
    GIVEN.clear()
    return smoke.Roles(smoke.SmokeSupervisor(), T1Worker(runner=_fake_cli),
                       smoke.SmokeReviewer(), smoke.SmokeRefusingSandbox())


def test_T1_the_worker_call_lines_carry_the_task_id(world, tmp_path, monkeypatch):  # noqa: F811
    monkeypatch.setattr(headless.tempfile, "mkdtemp",
                        lambda prefix="": "/nonexistent/cyberorch-headless-nc9")
    smoke = importlib.import_module("scripts.shadow_lab.smoke_roles")
    factory = "tests.test_d69_nc9:build_t1"
    reg = _shadow_registration(
        files=("scripts/shadow_lab/smoke_roles.py", "tests/test_d69_nc9.py"),
        digests=run_shadow.role_digests(build_t1()), shadow_factory=factory,
        role_classes={"worker": (T1Worker,), "supervisor": (smoke.SmokeSupervisor,),
                      "reviewer": (smoke.SmokeReviewer,), "sandbox": (smoke.SmokeRefusingSandbox,)},
        engagements=(world.engagement_id,))
    record = tmp_path / "t1.jsonl"
    with enrolled(world.engagement_id):
        run_shadow.main(_argv(record, factory=factory), registration=reg, git=_Git(),
                        register=lambda *a: None)
    lines = [json.loads(x) for x in record.read_text().splitlines()]
    calls = [line for line in lines if line["line"] == "call"]
    worker = [line for line in calls if line["role"] == "worker"]
    assert worker and len(worker) == len(GIVEN), lines
    assert [line.get("task_id") for line in worker] == GIVEN and all(GIVEN), (worker, GIVEN)
    assert [line for line in calls if line["role"] != "worker" and "task_id" in line] == []


# == Q: Q1 kept out of the harness's proposals =====================================================


def test_Q1_the_loop_adapter_passes_no_plan_fit_validator(monkeypatch):
    from harness import loop_adapter
    seen = []

    def spy(**kwargs):
        seen.append(kwargs)
        return "outcome"

    monkeypatch.setattr(loop_adapter, "propose_action", spy)
    roles = compliant.build()
    adapter = loop_adapter.LoopAdapter(
        enrolment=SimpleNamespace(enrolled=lambda: ()), supervisor=roles.supervisor,
        worker=roles.worker, reviewer=roles.reviewer, sandbox=roles.sandbox, objective="o",
        window_limit=25)
    task_id = f"T-{uuid.uuid4().hex}"
    proposal = ProposedAction(
        action="network.scan", target={"logical_identity": {"type": "ip", "value": LAB_TARGET}},
        authorization={"source": "engagement_scope", "scope_object_id": "SCOPE-NC9"},
        discovery={"source": "explicit_scope"}, task_id=task_id)
    assert adapter.propose("ENG-NC9", task_id, proposal, object(), "k") == "outcome"
    assert len(seen) == 1 and seen[0].get("plan_fit_validator") is None, seen


# == L: the laboratory's banner target =============================================================


def test_L1_the_banner_target_is_run_3s_program_and_banner_on_the_lab_network():
    from tool_gateway.sandbox import DockerSandbox
    lab = importlib.import_module("scripts.shadow_lab.start_lab_banner")
    ran, ensured = [], []

    def docker(argv, **kwargs):
        ran.append(list(argv))
        return subprocess.CompletedProcess(argv, 0, "", "")

    sandbox = SimpleNamespace(ensure_network=lambda allow: ensured.append(list(allow)),
                              network_name=DockerSandbox().network_name)
    assert lab.main(run=docker, sandbox=sandbox) == 0
    network = DockerSandbox().network_name([LAB_SUBNET])
    assert ensured == [[LAB_SUBNET]]
    runs = [argv for argv in ran if argv[:2] == ["docker", "run"]]
    assert len(runs) == 1, ran
    argv = runs[0]
    assert argv[argv.index("--pull") + 1] == "never"
    assert argv[argv.index("--network") + 1] == network
    assert argv[argv.index("--ip") + 1] == LAB_TARGET
    program, banner = argv[-2], base64.b64decode(argv[-1])
    assert argv[-3] == "-c" and program == _run3("SERVER_PROGRAM") and banner == _run3("BANNER")
    assert f's.bind(("0.0.0.0", {LAB_PORT}))' in program
