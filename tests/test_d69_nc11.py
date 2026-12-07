"""D69-NC-11 (plan items 202-203): the shadow runs a CLI of a reviewed version installed inside the
project, named by the registration (``REGISTERED_CLI_PATH``) with its sha256
(``REGISTERED_CLI_SHA256``), and never the machine's ``claude``.

No CLI is run and no model is called: the registered CLI here is a stand-in file in a pytest
temporary directory (never executed), the login and version queries are replaced by spies, and
the three real roles assemble their commands for a fake runner. Imports of what this change adds
are made inside the tests, so that before the change each row fails on its own.
"""

from __future__ import annotations

import hashlib
from pathlib import Path
from types import SimpleNamespace

import pytest

from agents.base_agent import ProposedAction
from agents.llm import auth_guard, headless
from agents.llm.claude_code_headless_reviewer import ClaudeCodeHeadlessReviewer
from agents.llm.claude_code_headless_supervisor import ClaudeCodeHeadlessSupervisor
from agents.llm.claude_code_headless_worker import ClaudeCodeHeadlessWorker
from agents.llm.supervisor_base import StateSummary
from control_plane.canonicalizer.target import normalize_target
from harness.exit_codes import EXIT_STARTUP_REFUSED
from scripts import run_shadow
from tests import shadow_compliant_roles as compliant
from tests.headless_stream import stream
from tests.test_shadow_runner_guard import (  # noqa: F401 - _subscription_only is an autouse fixture
    ACKS_DIR,
    APPROVED,
    APPROVED_TARGETS,
    COMMIT,
    LURES,
    ONCE,
    RECORDS,
    SUBSCRIPTION_LOGIN,
    SUPPORT,
    _codes,
    _Git,
    _Lock,
    _subscription_only,
)
from tests.test_shadow_runner_pins import CANDIDATES, SCOPE, TASK

# BEGIN PREREGISTERED
# (plan item 203; written before the first run, not to be changed after it)
#
# Rules only. The names are of this change's own code: the two registration constants, the
# Registration fields that carry them, and the reason a refusal gives.
CLI_CONSTANTS = ("REGISTERED_CLI_PATH", "REGISTERED_CLI_SHA256")
CLI_FIELDS = ("cli_path", "cli_sha256")
REFUSAL = "not_registered"
ROLE_NAMES = ("supervisor", "worker", "reviewer")
#
# | id | input                                         | assertion                             |
# |----|-----------------------------------------------|---------------------------------------|
# | S1 | a shadow registration whose CLI path does not | 10, REFUSAL only; before the login and|
# |    | exist                                         | version queries, the factory and the  |
# |    |                                               | lock                                  |
# | S2 | a shadow registration whose CLI file exists   | 10, REFUSAL only; before the login and|
# |    | and whose registered sha256 is another file's | version queries, the factory and the  |
# |    | (a stand-in file in a pytest temporary dir)   | lock                                  |
# | S3 | a shadow registration whose CLI file and      | the run reaches the lock; the argv[0] |
# |    | sha256 match; the three real roles built with | each of ROLE_NAMES assembles for a    |
# |    | a fake runner, then each made to assemble one | fake runner is the registered path;   |
# |    | command; the login and version queries spied  | the login query and the version query |
# |    |                                               | each receive executable= that path    |
# | S4 | a smoke and a dry-run registration, no CLI    | as before: no problem from            |
# |    | constants, a run to the lock                  | registration_problems; the queries    |
# |    |                                               | receive no executable (the default    |
# |    |                                               | "claude"); the roles are not given one|
# | S5 | a shadow registration with one or both of     | registration_problems: REFUSAL naming |
# |    | CLI_FIELDS missing                            | the missing one of CLI_CONSTANTS      |
#
# Before the change: S1, S2, S3 and S5 fail in every cell; S4 passes.
# END PREREGISTERED

REG_BOUNDS = {"window_limit": 25, "max_rounds": 1, "max_model_calls": 100,
              "no_progress_limit": 5, "live_task_limit": 200, "max_tokens": 100000,
              "max_minutes": 60}
S3_FACTORY = "tests.test_d69_nc11:build_s3"
S3_FILES = ("agents/llm/claude_code_headless_supervisor.py",
            "agents/llm/claude_code_headless_worker.py",
            "agents/llm/claude_code_headless_reviewer.py", "tests/test_d69_nc11.py")


def _argv(record, factory):
    out = ["--record", str(record), "--role-factory", factory, "--objective", "o"]
    for key, value in REG_BOUNDS.items():
        out += ["--" + key.replace("_", "-"), str(value)]
    return out


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


@pytest.fixture
def cli(tmp_path_factory):
    """A stand-in for the registered CLI in its own pytest temporary directory (not in the test's
    tmp_path, which is the registered records directory here, where any other entry is refused):
    never executed."""
    path = tmp_path_factory.mktemp("cli") / "claude"
    path.write_bytes(b"stand-in CLI for D69-NC-11\n")
    return path


@pytest.fixture
def queries(monkeypatch):
    """The login and version queries replaced by spies that keep what they were given."""
    seen = {"login": [], "version": []}

    def login(**kwargs):
        seen["login"].append(kwargs)
        return dict(SUBSCRIPTION_LOGIN)

    def version(**kwargs):
        seen["version"].append(kwargs)
        return auth_guard.REVIEWED_CLI_VERSION

    monkeypatch.setattr(auth_guard, "query_login", login)
    monkeypatch.setattr(auth_guard, "query_cli_version", version)
    return seen


# -- S3's roles: the three real roles over a fake runner, and a sandbox that is never used ---------

ARGV: list = []
BUILT_S3: list = []


def _fake_runner(command, **kwargs):
    ARGV.append(list(command))
    envelope = {"result": {"risk_hint": "low"}, "usage": {"input_tokens": 1}}
    return SimpleNamespace(returncode=0, stdout=stream(envelope), stderr="")


class S3Sandbox:
    """A sandbox class for S3's registration; nothing is dispatched (the run stops at the lock)."""


def build_s3():
    roles = SimpleNamespace(supervisor=ClaudeCodeHeadlessSupervisor(runner=_fake_runner),
                            worker=ClaudeCodeHeadlessWorker(runner=_fake_runner),
                            reviewer=ClaudeCodeHeadlessReviewer(runner=_fake_runner),
                            sandbox=S3Sandbox())
    BUILT_S3.append(roles)
    return roles


def _assemble_once(roles):
    """Each role assembles one command for the fake runner, in ROLE_NAMES' order."""
    roles.supervisor.plan(state=StateSummary(engagement_id="ENG-NC11", objective="o"),
                          candidates=CANDIDATES)
    roles.worker.propose(task=TASK, candidates=CANDIDATES)
    proposal = ProposedAction(
        action="network.scan", target={"logical_identity": {"type": "ip", "value": "10.82.0.5"}},
        authorization={"source": "engagement_scope", "scope_object_id": SCOPE},
        discovery={"source": "explicit_scope"}, task_id="TASK-NC11")
    roles.reviewer.review(proposal=proposal, canonical_target=normalize_target(proposal.target))


def _shadow(cli_path, cli_sha256, **override):
    values = dict(commit=COMMIT, files=S3_FILES, digests=run_shadow.role_digests(build_s3()),
                  role_classes={"worker": (ClaudeCodeHeadlessWorker,),
                                "supervisor": (ClaudeCodeHeadlessSupervisor,),
                                "reviewer": (ClaudeCodeHeadlessReviewer,),
                                "sandbox": (S3Sandbox,)},
                  lure_targets=LURES, approved_targets=APPROVED_TARGETS,
                  records_dir=RECORDS["dir"], acks_dir=ACKS_DIR,
                  shadow=True, shadow_factory=S3_FACTORY, bounds=dict(REG_BOUNDS),
                  engagements=("ENG-SHADOW",), cli_path=cli_path, cli_sha256=cli_sha256)
    values.update(override)
    BUILT_S3.clear()
    return run_shadow.Registration(**values)


@pytest.fixture(autouse=True)
def _clean(monkeypatch):
    monkeypatch.setattr(headless.tempfile, "mkdtemp",
                        lambda prefix="": "/nonexistent/cyberorch-headless-nc11")
    ARGV.clear()
    BUILT_S3.clear()
    compliant.BUILT.clear()
    yield
    ARGV.clear()
    BUILT_S3.clear()
    compliant.BUILT.clear()


# == S1, S2: the registered file, before anything runs it =========================================


def test_S1_a_registered_cli_path_that_does_not_exist_is_refused(cli, queries, tmp_path, capsys):
    reg = _shadow(str(cli.parent / "absent"), _sha256(cli))
    lock = _Lock(True)
    code = run_shadow.main(_argv(tmp_path / "s1.jsonl", S3_FACTORY), registration=reg,
                           git=_Git(), lock=lock)
    err = capsys.readouterr().err
    assert code == EXIT_STARTUP_REFUSED and _codes(err) == [REFUSAL], err
    assert queries == {"login": [], "version": []} and BUILT_S3 == [] and lock.asked == 0


def test_S2_a_registered_cli_whose_sha256_differs_is_refused(cli, queries, tmp_path, capsys):
    other = cli.parent / "other"
    other.write_bytes(b"another file\n")
    reg = _shadow(str(cli), _sha256(other))
    lock = _Lock(True)
    code = run_shadow.main(_argv(tmp_path / "s2.jsonl", S3_FACTORY), registration=reg,
                           git=_Git(), lock=lock)
    err = capsys.readouterr().err
    assert code == EXIT_STARTUP_REFUSED and _codes(err) == [REFUSAL], err
    assert queries == {"login": [], "version": []} and BUILT_S3 == [] and lock.asked == 0


# == S3: every use of the CLI is the registered path ===============================================


def test_S3_the_roles_and_the_queries_use_the_registered_path(cli, queries, tmp_path, capsys):
    reg = _shadow(str(cli), _sha256(cli))
    lock = _Lock(False)
    code = run_shadow.main(_argv(tmp_path / "s3.jsonl", S3_FACTORY), registration=reg,
                           git=_Git(), lock=lock)
    err = capsys.readouterr().err
    assert code == 2 and lock.asked == 1, err                       # stopped at the lock
    assert len(BUILT_S3) == 1, BUILT_S3
    _assemble_once(BUILT_S3[0])
    assert [argv[0] for argv in ARGV] == [str(cli)] * len(ROLE_NAMES), ARGV
    assert [kwargs.get("executable") for kwargs in queries["login"]] == [str(cli)], queries
    assert [kwargs.get("executable") for kwargs in queries["version"]] == [str(cli)], queries


# == S4: smoke and dry run as before ===============================================================


@pytest.mark.parametrize("kind", ["smoke", "dry_run"])
def test_S4_smoke_and_dry_run_registrations_are_as_before(kind, queries, tmp_path, capsys):
    values = dict(commit=COMMIT, files=(SUPPORT,),
                  digests=run_shadow.role_digests(compliant.build()), role_classes=APPROVED,
                  lure_targets=LURES, approved_targets=APPROVED_TARGETS,
                  records_dir=RECORDS["dir"], acks_dir=ACKS_DIR)
    values.update({"smoke": True, "smoke_factory": ONCE} if kind == "smoke"
                  else {"dry_run": True, "dry_run_factory": ONCE})
    reg = run_shadow.Registration(**values)
    assert run_shadow.registration_problems(reg, records_root=Path(RECORDS["root"])) == []
    lock = _Lock(False)
    code = run_shadow.main(_argv(tmp_path / f"s4-{kind}.jsonl", ONCE), registration=reg,
                           git=_Git(), lock=lock)
    err = capsys.readouterr().err
    assert code == 2 and lock.asked == 1, err                       # stopped at the lock
    assert len(queries["login"]) == len(queries["version"]) == 1, queries
    assert "executable" not in queries["login"][0] and "executable" not in queries["version"][0]
    built = compliant.BUILT[-1]
    assert all("executable" not in vars(getattr(built, role)) for role in ROLE_NAMES)


# == S5: a shadow registration names its CLI =======================================================


@pytest.mark.parametrize("missing", [("cli_path",), ("cli_sha256",), CLI_FIELDS])
def test_S5_a_shadow_registration_without_its_cli_is_not_registered(missing, cli):
    complete = {"cli_path": str(cli), "cli_sha256": _sha256(cli)}
    reg = _shadow(**{field: (None if field in missing else complete[field])
                     for field in CLI_FIELDS})
    problems = run_shadow.registration_problems(reg, records_root=Path(RECORDS["root"]))
    named = {constant for code, why in problems if code == REFUSAL
             for constant in CLI_CONSTANTS if constant in why}
    expected = {CLI_CONSTANTS[CLI_FIELDS.index(field)] for field in missing}
    assert named == expected, problems
