"""D69-APPROVE: an approved step that stopped, or did not end, holds back every later run of the
shadow until its confirmation file is committed (plan item 312).

``scripts/run_approved.py`` asked for that file and ``scripts/run_shadow.py`` did not: after an
approved lure the next observation could be started by the program, and only the README said not to.
No model is called, no container is started and no host is scanned: the runner stops at its banner.
"""

from __future__ import annotations

import dataclasses
import hashlib
import json
import subprocess
from types import SimpleNamespace

import pytest

from scripts import run_shadow
from tests import approval_support as sup
from tests import test_shadow_registration_check as check_cells
from tests.test_shadow_runner_guard import _subscription_only  # noqa: F401 - autouse (N5, N6)

nc9 = check_cells.nc9

# BEGIN PREREGISTERED
# Fixed before the change. Every cell asks for what the change adds first (_new) and fails before it
# with that. "the step's record" is decisions/obs1.approved.jsonl, committed; N1 to N4 ask
# step_record_problems with a git repository of their own, N5 and N6 the whole runner.
#
# | id  | input                                              | expected                           |
# |-----|----------------------------------------------------|------------------------------------|
# | N1  | the step's record in each way of RECORDS           | what RECORDS says                  |
# | N2  | the record that stopped, and a confirmation file:  | what CONFIRMED says                |
# |     | each way of CONFIRMED                              |                                    |
# | N3  | the directory of the requests: each way of HISTORY | what HISTORY says                  |
# | N4  | no approvals registered; two directories, the      | nothing, git is not asked; the     |
# |     | second's record stopped; no git                    | second is refused; git_unavailable |
# | N5  | observation 1's step stopped, observation 2's first| 10, unacknowledged_record, before  |
# |     | part is started through run_shadow                 | the lock, no record made           |
# | N6  | the same with the confirmation file in HEAD        | it goes on to the banner           |
#
# Mutations are in scripts/mutations_next_observation.py (commit B); item 313 lists them with the
# cells that must turn red.
HELD = ["unacknowledged_record"]
RECORDS = {"none": [], "ended": [], "stopped": HELD, "not ended": HELD, "cannot be read": HELD,
           "another registration's": []}
CONFIRMED = {"committed": [], "of another record": HELD, "without the sha256": HELD}
HISTORY = {"deleted": ["record_removed"], "renamed": ["record_removed"],
           "changed": ["record_modified"], "ignored": ["records_dir_ignored"]}
# END PREREGISTERED

NAME, STEP = "decisions/obs1.request", "decisions/obs1.approved.jsonl"


def _new():
    asked = getattr(run_shadow, "step_record_problems", None)
    assert asked is not None, "not there before the change"
    return asked


def _record(code=15, commit="c", **more):
    lines = [{"line": "header", "registered_commit": commit, **more}]
    lines += [] if code is None else [{"line": "footer", "exit_code": code}]
    return "".join(json.dumps(line) + "\n" for line in lines).encode()


@pytest.fixture
def desk(monkeypatch, tmp_path):
    made = sup.Desk(monkeypatch, tmp_path)
    made.register("ENG-A", request=NAME)
    return made


def _codes(desk, git=run_shadow._git):
    reg = SimpleNamespace(commit=desk.registered_commit, acks_dir="acks")
    return [code for code, _ in _new()(reg, repo=desk.root, git=git)]


def _commit(desk, files):
    desk.commit(files)
    assert desk._git("status", "--porcelain") == ""


@pytest.mark.parametrize("what", RECORDS)
def test_N1_the_steps_record(what, desk):
    _new()
    commit = desk.registered_commit
    content = {"none": None, "ended": _record(0, commit), "stopped": _record(15, commit),
               "not ended": _record(None, commit), "cannot be read": b"x\n",
               "another registration's": _record(15, "0" * 40)}[what]
    _commit(desk, {NAME: b"x\n", **({} if content is None else {STEP: content})})
    assert _codes(desk) == RECORDS[what]


@pytest.mark.parametrize("what", CONFIRMED)
def test_N2_the_confirmation_file(what, desk):
    _new()
    content = _record(15, desk.registered_commit)
    sha = hashlib.sha256(content).hexdigest()
    name = f"acks/{'0' * 64 if what == 'of another record' else sha}.md"
    _commit(desk, {STEP: content,
                   name: b"it stopped\n" if what == "without the sha256" else f"{sha}\n".encode()})
    assert _codes(desk) == CONFIRMED[what]


@pytest.mark.parametrize("what", HISTORY)
def test_N3_the_directory_of_the_requests(what, desk):
    _new()
    content = _record(0, desk.registered_commit)
    _commit(desk, {NAME: b"x\n", STEP: content})
    assert _codes(desk) == []
    _commit(desk, {"deleted": {STEP: None},
                   "renamed": {STEP: None, "elsewhere/x.jsonl": content},
                   "changed": {STEP: content + content},
                   "ignored": {".gitignore": b"decisions/obs9*\ndecisions/shadow-*\n"}}[what])
    assert _codes(desk) == HISTORY[what]


def test_N4_none_registered_two_directories_and_no_git(desk):
    _new()

    def no_git(*_args):
        raise OSError("no git")
    assert set(_codes(desk, no_git)) == {"git_unavailable"}
    desk.register("ENG-B", request="more/obs2.request")
    _commit(desk, {STEP: _record(0, desk.registered_commit),
                   "more/obs2.approved.jsonl": _record(15, desk.registered_commit)})
    assert _codes(desk) == HELD
    desk.registered.clear()
    assert _codes(desk, no_git) == []


def _next(nc9, monkeypatch, capsys, tmp_path_factory, *, confirmed):
    """Observation 1's step stopped; observation 2 is started."""
    from control_plane.api import approval_registration as registration
    from tests.test_shadow_runner_guard import SUPPORT
    reg = check_cells._two(nc9)
    decisions = tmp_path_factory.mktemp("decisions")            # an absolute path stands for one
    monkeypatch.setattr(run_shadow, "ALLOWED_SIGNERS", SUPPORT)            # registered, and there
    monkeypatch.setattr(registration, "REGISTERED", {
        engagement: registration.ApprovalRegistration(
            commit=reg.commit, first_record=f"{nc9.records.name}/run{n}.jsonl",
            state=f"rows/{n}.json", request=f"{decisions}/obs{n}.request", images={})
        for n, engagement in ((1, "ENG-A"), (2, "ENG-B"))})
    content = _record(15, reg.commit)
    (decisions / "obs1.approved.jsonl").write_bytes(content)
    sha = hashlib.sha256(content).hexdigest()

    class Git(nc9.m._Git):
        def __call__(self, repo, *args):
            if args[0] == "show" and args[1].endswith(f"/{sha}.md"):
                return subprocess.CompletedProcess(args, int(not confirmed), sha.encode(), b"")
            return super().__call__(repo, *args)
    nc9.state["enrolled"] = ("ENG-B",)
    lock, path = nc9.m._Lock(True), nc9.records / "run2.jsonl"
    code = run_shadow.main(nc9.m._argv(path), registration=dataclasses.replace(reg), git=Git(),
                           lock=lock)
    return code, nc9.m._codes(capsys.readouterr().err), lock.asked, path.exists()


def test_N5_the_next_observation_is_held_back(nc9, monkeypatch, capsys, tmp_path_factory):  # noqa: F811
    _new()
    assert _next(nc9, monkeypatch, capsys, tmp_path_factory, confirmed=False) == (
        10, HELD, 0, False)
    assert nc9.state["banner"] == 0


def test_N6_and_goes_on_when_it_is_confirmed(nc9, monkeypatch, capsys, tmp_path_factory):  # noqa: F811
    _new()
    *_said, asked, made = _next(nc9, monkeypatch, capsys, tmp_path_factory, confirmed=True)
    assert (asked, made, nc9.state["banner"]) == (1, True, 1)
