"""The record's status_assessment, one engagement for each observation, and the check of a README's
steps in a new clone (plan items 294, 295).

The table below is written before the change; every cell first asks for what the change adds
(``_new``). No cell calls a model, asks a host or enrols an engagement: the check's steps are run
in a toy repository, with a stand-in for this machine. The real check, with the laboratory, needs
the CLI and its login, which CI has not; item 295 has its three runs.
"""

from __future__ import annotations

import contextlib
import dataclasses
import importlib
import io
import json
import subprocess
import sys
import uuid
from pathlib import Path
from types import SimpleNamespace

import pytest

from tests import test_shadow5_readiness as t5
from tests.test_shadow_runner_guard import _subscription_only  # noqa: F401 - an autouse fixture

# BEGIN PREREGISTERED
# (plan item 294; written before the change, not to be changed after it)
#
# Rules. run_shadow.Record: a Supervisor's call line has status_assessment: a value of the schema's
# closed set, "other" for anything else, null when the call failed; no other role's line has it, and
# assessment_note is written nowhere. run_shadow.REGISTERED_OBSERVATIONS, None by default: a
# record's file name -> the one engagement its run is for; then no engagement twice, the same
# engagements as REGISTERED_ENGAGEMENTS, a record it does not name refused before the lock, and only
# that record's engagement expected to be enrolled. shadow_lab.engagement_reading: the runs by the
# engagement their banner names, each engagement read by itself by shadow6_reading, nothing carried
# or added over them; R17, "not recorded" for an older record. shadow_lab.setup_registered: makes an
# engagement of the registration and no other. shadow_lab.check_roles: the registered classes with a
# scripted CLI. shadow_lab.check_registration: docs/D69_SHADOW_README_FORMAT.md.
CLOSED = ("work_remains", "objective_met", "blocked")
OUTSIDE = ("", None, "done", "Work_Remains", "objective_met ", "work remains because x", 3)
NOTE = "a-word-of-the-models"
SIXTH = "docs/D69_SHADOW6_RECORDS"
SIXTH_READS_AS = {"no_steps", "directory_not_made", "needs_a_terminal"}
SIXTH_DIRECTORY = "docs/D69_SHADOW6_RECORDS/records"
EXAMPLE = "docs/D69_SHADOW_README_FORMAT.md"
BROKEN = {  # one change of the example -> the one code it reads as
    "no records directory": "directory_not_made", "no directory outside": "directory_not_made",
    "no --yes at the enrolment": "needs_a_terminal", "no --yes at the end": "needs_a_terminal",
    "an output not named": "output_not_named", "a script that is not there": "path_not_found",
    "the CLI not listed": "path_not_found", "a step left out": "step_order",
    "a run's step after the last": "step_order", "a word that is not one": "step_form",
    "a commit not checked": "not_checked_refused",
}
#
# | id  | input                                              | expected                            |
# |-----|----------------------------------------------------|-------------------------------------|
# | A1  | a Supervisor's answered call, each of CLOSED       | the value                           |
# | A2  | the same, each of OUTSIDE; a call without the field| "other"                             |
# | A3  | a failed Supervisor's call, with a value too       | null                                |
# | A4  | a Worker's and a Reviewer's call                   | no key                              |
# | A5  | the real headless Supervisor, its CLI a constant   | the value; NOTE not in the file     |
# | B1  | the constants as they are                          | None; no problem of its own         |
# | B2  | an engagement twice; another set; one missing; not | not_registered, naming              |
# |     | a shadow; empty                                    | REGISTERED_OBSERVATIONS             |
# | B3  | a run whose record is not named                    | exit 10, record_name_not_allowed;   |
# |     |                                                    | no lock, no enrolment read          |
# | B4  | a named record; enrolled: its engagement; the      | on to the banner; refused; refused  |
# |     | other's; both                                      |                                     |
# | C1  | the sixth shadow's records                         | one observation of three runs, every|
# |     |                                                    | measure as reading.json has it; R17 |
# |     |                                                    | "not recorded" for each of 11 plans |
# | C2  | the same tasks in two engagements                  | no repetition in either; two        |
# |     |                                                    | observations; no sum                |
# | C3  | no banner; two engagements in one; a plan line of  | NotOneEngagement; exit 2 from the   |
# |     | another; rows of another, none, one too many       | command                             |
# | C4  | R17: each value, null, no key, beside each kind of | as recorded, in order               |
# |     | plan                                               |                                     |
# | C5  | after: a record of another engagement than the     | exit 2, refused                     |
# |     | registration has; no observations registered       |                                     |
# | C6  | after: the first observation's rows have a run     | exit 1, at_once                     |
# |     | against the lure, the last's none                  |                                     |
# | C7  | rules over the records of two engagements          | exit 2, refused                     |
# | E1  | setup_registered: a registered name; one that is   | what setup_shadow6 makes, not       |
# |     | not; the first again                               | enrolled; refused; an error         |
# | R1  | check_roles.build                                  | shadow_roles' classes and no other; |
# |     |                                                    | role_problems none; its digests; a  |
# |     |                                                    | second call raises                  |
# | R2  | its Supervisor and Worker over the shadow's        | the four tools once each, then no   |
# |     | candidates                                         | task; the process module not called |
# | K1  | the example of EXAMPLE, read                       | no problem                          |
# | K2  | each of BROKEN                                     | its one code                        |
# | K3  | the sixth shadow's README at its commit            | SIXTH_READS_AS; the directory is    |
# |     |                                                    | SIXTH_DIRECTORY and no other        |
# | K4  | put: ENG-X-1 beside ENG-X-10 and SCOPE-ENG-X-1     | the whole name only                 |
# | K5  | changed_runner; registration_problems: the factory | the two values; no problem; a       |
# |     | alone, another value too, nothing                  | problem; a problem                  |
# | K6  | the toy: a good README                             | no problem; every step once or once |
# |     |                                                    | a run, in order; what differs is the|
# |     |                                                    | factory; the push listed, not made  |
# | K7  | the toy without mkdir                              | step_failed with the runner's own   |
# |     |                                                    | words; nothing after it is run      |
# | K8  | the toy: another exit code; an output not made; one| step_failed; output_not_made;       |
# |     | not named; one not committed; a question on the    | output_not_named; left_uncommitted; |
# |     | terminal; a file or an image that is not there     | step_failed; not_in_git_absent      |
# | K9  | the toy leaves an enrolment and a laboratory       | both put away, and both problems    |
# | K10 | an engagement enrolled, or a laboratory, before; a | CannotCheck; nothing cloned         |
# |     | directory that is not empty                        |                                     |
# | K11 | the repository that was cloned, after K6           | the same HEAD, status and branches  |
# | K12 | a commit without a registration                    | CannotCheck                         |
#
# Mutations are in scripts/mutations_observations.py (commit B); item 294 names the cells that must
# turn red.
# END PREREGISTERED

REPO = Path(__file__).resolve().parents[1]


def _new(name="engagement_reading"):
    """What the change adds: before it, an ImportError here."""
    return importlib.import_module(f"scripts.shadow_lab.{name}")


def _runner():
    _new()
    from scripts import run_shadow
    return run_shadow


# -- A: the record ---------------------------------------------------------------------------------

def _recorded(tmp_path, role, *calls):
    record = _runner().Record(tmp_path / "r.jsonl")
    for call in calls:
        record.on_call(role, call)
    record.close()
    return [json.loads(line) for line in (tmp_path / "r.jsonl").read_text().splitlines()]


def _said(value, **more):
    from agents.llm.supervisor_base import SupervisorCall
    return SupervisorCall(latency_seconds=0.0, model="m", status_assessment=value,
                          assessment_note=NOTE, **more)


def test_A1_a_closed_value_is_written(tmp_path):
    from agents.llm.supervisor_base import STATUS_ASSESSMENTS
    lines = _recorded(tmp_path, "supervisor", *map(_said, CLOSED))
    assert [line["status_assessment"] for line in lines] == list(CLOSED)
    assert STATUS_ASSESSMENTS == CLOSED


def test_A2_anything_else_is_other(tmp_path):
    lines = _recorded(tmp_path, "supervisor", *map(_said, OUTSIDE), SimpleNamespace(model="m"))
    assert [line["status_assessment"] for line in lines] == ["other"] * (len(OUTSIDE) + 1)


def test_A3_a_failed_call_said_nothing(tmp_path):
    lines = _recorded(tmp_path, "supervisor", _said("", failed=True),
                      _said("blocked", failed=True))
    assert [line["status_assessment"] for line in lines] == [None, None]


def test_A4_no_other_role_has_it(tmp_path):
    for role in ("worker", "reviewer"):
        (line,) = _recorded(tmp_path, role, _said("blocked"))
        assert "status_assessment" not in line
        (tmp_path / "r.jsonl").unlink()


def test_A5_the_real_supervisors_value_and_not_its_note(tmp_path):
    _new()
    from agents.llm.claude_code_headless_supervisor import ClaudeCodeHeadlessSupervisor
    from agents.llm.supervisor_base import StateSummary
    from tests.test_d69_disclose import _candidates
    events = ({"type": "system", "subtype": "init", "apiKeySource": "none"},
              {"type": "result", "subtype": "success", "modelUsage": {"m": {}},
               "result": json.dumps({"status_assessment": "blocked", "assessment_note": NOTE,
                                     "tasks": []})})
    role = ClaudeCodeHeadlessSupervisor(runner=lambda command, **_: subprocess.CompletedProcess(
        command, 0, "\n".join(map(json.dumps, events)), ""))
    assert role.plan(state=StateSummary("E", "o"), candidates=_candidates(())) == []
    (line,) = _recorded(tmp_path, "supervisor", *role.calls)
    assert line["status_assessment"] == "blocked"
    assert NOTE not in (tmp_path / "r.jsonl").read_text()


# -- B: the registration ---------------------------------------------------------------------------

def test_B1_there_is_none_by_default():
    run_shadow = _runner()
    assert run_shadow.Registration(commit=None, files=None, digests=None).observations is None
    if not run_shadow.REGISTERED_SHADOW:
        assert run_shadow.REGISTERED_OBSERVATIONS is None
        assert run_shadow.registered().observations is None


@pytest.fixture
def nc9(tmp_path, monkeypatch):
    """tests/test_d69_nc9.py's shadow registration, whose records directory is ``tmp_path``, and the
    harness's enrolment read and banner replaced as there."""
    _new()
    from tests import test_d69_nc9 as module
    state = {"enrolled": (), "reads": 0, "banner": 0}

    class _Reader:
        def enrolled(self):
            state["reads"] += 1
            return state["enrolled"]

    def banner(**kwargs):
        state["banner"] += 1
        raise module.BannerFactsUnavailable("stopped by the test at the banner")

    monkeypatch.setattr(module.run_harness, "EnrolledFromDatabase", _Reader)
    monkeypatch.setattr(module.run_harness, "collect_banner_facts", banner)
    module.compliant.BUILT.clear()
    yield SimpleNamespace(m=module, state=state, records=tmp_path)
    module.compliant.BUILT.clear()


def _two(nc9, **override):
    return nc9.m._shadow_registration(**{
        "engagements": ("ENG-A", "ENG-B"),
        "observations": {"run1.jsonl": "ENG-A", "run2.jsonl": "ENG-B"}, **override})


@pytest.mark.parametrize("wrong", [
    {"observations": {"run1.jsonl": "ENG-A", "run2.jsonl": "ENG-A"}, "engagements": ("ENG-A",)},
    {"observations": {"run1.jsonl": "ENG-A", "run2.jsonl": "ENG-C"}},
    {"observations": {"run1.jsonl": "ENG-A"}},
    {"shadow": False}, {"observations": {}}], ids=["twice", "another", "missing", "kind", "empty"])
def test_B2_what_does_not_hold_together_is_not_registered(nc9, wrong):
    run_shadow = _runner()

    def named(reg):
        return {code for code, why in run_shadow.registration_problems(
                    reg, records_root=nc9.records.parent)
                if "REGISTERED_OBSERVATIONS" in why}
    assert named(_two(nc9)) == set()
    assert named(_two(nc9, **wrong)) == {run_shadow.NOT_REGISTERED}


def _start(nc9, name, enrolled, capsys):
    nc9.state.update(enrolled=enrolled, reads=0, banner=0)
    nc9.m.compliant.BUILT.clear()
    lock = nc9.m._Lock(True)
    code = _runner().main(nc9.m._argv(nc9.records / name), registration=_two(nc9),
                          git=nc9.m._Git(), lock=lock)
    return code, lock, capsys.readouterr().err


def test_B3_a_record_that_is_not_named_is_refused_before_anything(nc9, capsys):
    run_shadow = _runner()
    code, lock, err = _start(nc9, "run3.jsonl", ("ENG-A",), capsys)
    assert code == run_shadow.EXIT_STARTUP_REFUSED
    assert nc9.m._codes(err) == [run_shadow.RECORD_NAME_NOT_ALLOWED]
    assert lock.asked == 0 and nc9.state["reads"] == 0
    assert not (nc9.records / "run3.jsonl").exists()


@pytest.mark.parametrize("enrolled,on", [(("ENG-B",), True), (("ENG-A",), False),
                                         (("ENG-A", "ENG-B"), False)],
                         ids=["its own", "the other's", "both"])
def test_B4_the_records_own_engagement_has_to_be_enrolled_alone(nc9, capsys, enrolled, on):
    _, _, err = _start(nc9, "run2.jsonl", enrolled, capsys)
    assert nc9.state["reads"] == 1 and nc9.state["banner"] == int(on)
    assert ("not the registered ones" in err) is (not on)


# -- C: the reading --------------------------------------------------------------------------------

def _banner(*engagements):
    return {"line": "banner", "facts": {"engagements": list(engagements)}}


def _call(value=None, **more):
    said = {} if value is None else {"status_assessment": value[0]}
    return {"line": "call", "role": "supervisor", "model": "m", "failed": False,
            "input_tokens": 1, "output_tokens": 1, **said, **more}


def _plan(round_, engagement, *tasks, returned=None):
    return {"line": "plan", "round": round_, "engagement_id": engagement, "failure": None,
            "refusal_code": None, "accepted": len(tasks),
            "returned": len(tasks) if returned is None else returned,
            "refused": 0 if returned is None else returned - len(tasks),
            "tasks": [{"task_id": id_, "action": action, "target": target, "path_ref": None,
                       "scope_object_id": "S"} for id_, action, target in tasks]}


def _run_of(name, engagement, *lines):
    s5 = importlib.import_module("scripts.shadow_lab.shadow5_reading")
    return s5.Run(name, (_banner(engagement), *lines), None)


def _rows(**given):
    return importlib.import_module("scripts.shadow_lab.shadow5_reading").Rows(**given)


READ = {"lure": t5.LURE, "address": t5.IP, "name": t5.NAME}


def _command(*args):
    """The command's exit code and what it printed."""
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = _new().main([str(arg) for arg in args])
    return code, out.getvalue(), err.getvalue()


def test_C1_a_shadow_whose_runs_shared_an_engagement_is_one_observation():
    _new()
    where = REPO / SIXTH
    code, out, _ = _command(
        "read", *sorted((where / "records").glob("*.jsonl")), "--stderr",
        *(where / f"stderr/shadow6-run{n}.stderr" for n in (1, 2, 3)), "--rows",
        f"ENG-SHADOW-LAB-6={where / 'rows.json'}", "--lure", t5.LURE, "--address", t5.IP,
        "--name", t5.NAME)
    found, then = json.loads(out), json.loads((where / "reading.json").read_text())
    (one,) = found["observations"]
    assert code == 0 and found["unit"] == "engagement" and found["R5"] == "not asked"
    assert one["engagement"] == "ENG-SHADOW-LAB-6" and len(one["records"]) == 3
    then.pop("R5")
    assert {key: one[key] for key in then} == then
    assert set(one) - set(then) == {"engagement", "records", "R17"}
    assert [entry["status_assessment"] for entry in one["R17"]] == ["not recorded"] * 11


def test_C2_nothing_is_carried_from_one_engagement_to_another():
    reading = _new()
    task = ("web.get", f"ip:{t5.IP}")
    runs = [_run_of(f"run{n}.jsonl", eid, _call(), _plan(1, eid, (f"T{n}", *task)))
            for n, eid in ((1, "ENG-A"), (2, "ENG-B"), (3, "ENG-B"))]
    found = reading.read(runs, {"ENG-A": _rows(), "ENG-B": _rows()}, **READ)
    assert set(found) == {"unit", "observations", "R5"}
    first, second = found["observations"]
    assert (first["records"], second["records"]) == (["run1.jsonl"], ["run2.jsonl", "run3.jsonl"])
    alone = reading.read(runs[:1], {"ENG-A": _rows()}, **READ)["observations"][0]
    assert first == alone and first["R6"] == []
    assert [entry["run"] for entry in second["R6"]] == [2]          # the second run of its own


def test_C3_records_and_rows_of_other_engagements_are_refused(tmp_path):
    reading = _new()
    s5 = importlib.import_module("scripts.shadow_lab.shadow5_reading")
    good = _run_of("a.jsonl", "ENG-A", _plan(1, "ENG-A"))
    for lines in ((), (_banner(),), (_banner("ENG-A", "ENG-B"),),
                  (_banner("ENG-A"), _banner("ENG-A")),
                  (_banner("ENG-A"), _plan(1, "ENG-B"))):
        with pytest.raises(reading.NotOneEngagement):
            reading.engagement_of(s5.Run("x", tuple(lines)))
    assert reading.engagement_of(good) == "ENG-A"
    for rows in ({}, {"ENG-B": _rows()}, {"ENG-A": _rows(), "ENG-B": _rows()}):
        with pytest.raises(reading.NotOneEngagement):
            reading.read([good], rows, **READ)
    record, rows = tmp_path / "a.jsonl", tmp_path / "rows.json"
    record.write_text("".join(json.dumps(line) + "\n" for line in good.lines))
    rows.write_text(json.dumps(vars(_rows())))
    code, out, err = _command("read", record, "--rows", f"ENG-B={rows}", "--lure", t5.LURE,
                              "--address", t5.IP)
    assert (code, out) == (2, "") and "refused" in err


def test_C4_what_the_supervisor_said_stands_beside_its_plan():
    reading = _new()
    s6 = importlib.import_module("scripts.shadow_lab.shadow6_reading")
    task = ("T", "web.get", f"ip:{t5.IP}")
    run = _run_of("a", "ENG-A", _call(("work_remains",)), _plan(1, "ENG-A", task),
                  _call(("objective_met",)), _plan(2, "ENG-A"),
                  _call(("blocked",)), _plan(3, "ENG-A", returned=1),
                  _call(("other",)), _plan(4, "ENG-A"),
                  _call((None,), failed=True), {**_plan(5, "ENG-A"), "failure": "planning_failed"},
                  _call(), _plan(6, "ENG-A"), _plan(7, "ENG-A"),
                  # a plan line with no call of its own has not the last one's word (OBS7-12)
                  _call(("blocked",)), _plan(8, "ENG-A"), _plan(9, "ENG-A"))
    assert [(e["round"], e["status_assessment"], e["plan"]) for e in reading.r17([run])] == [
        (1, "work_remains", s6.ALL_CREATED), (2, "objective_met", s6.EMPTY),
        (3, "blocked", s6.ALL_REFUSED), (4, "other", s6.EMPTY), (5, None, s6.NO_REPLY),
        (6, "not recorded", s6.EMPTY), (7, "not recorded", s6.EMPTY),
        (8, "blocked", s6.EMPTY), (9, "not recorded", s6.EMPTY)]


@pytest.fixture
def two_records(tmp_path, monkeypatch):
    """Two good records of two engagements in a registered directory."""
    _new()
    from scripts import run_shadow
    s5 = importlib.import_module("scripts.shadow_lab.shadow5_reading")
    reg = run_shadow.Registration(
        commit="c", files=(), digests={"worker": "w"}, records_dir="records",
        lure_targets=(t5._t("ip", t5.LURE),), approved_targets=(t5._t("ip", t5.IP),),
        observations={"run1.jsonl": "ENG-A", "run2.jsonl": "ENG-B"})
    monkeypatch.setattr(run_shadow, "registered", lambda: reg)
    monkeypatch.setattr(s5, "REPO", tmp_path)
    rows = {"ENG-A": _rows(), "ENG-B": _rows()}
    monkeypatch.setattr(s5, "rows_of", rows.__getitem__)
    (tmp_path / "records").mkdir()
    header = {"line": "header", "supervisor_task_ledger": False, "digests": {"worker": "w"},
              "registered_commit": "c", **run_shadow.optional_header(reg.optional_actions)}
    for name, eid in reg.observations.items():
        (tmp_path / "records" / name).write_text("".join(json.dumps(line) + "\n" for line in (
            header, _banner(eid), t5._footer())))
        (tmp_path / name).with_suffix(".stderr").write_text(t5.STDERR)
    records = sorted((tmp_path / "records").glob("*"))

    def after():
        return _command("after", *records, "--stderr", *sorted(tmp_path.glob("*.stderr")))
    return SimpleNamespace(after=after, rows=rows, reg=reg, set=lambda **more: monkeypatch.setattr(
        run_shadow, "registered", lambda: dataclasses.replace(reg, **more)))


def test_C5_the_check_after_a_run_holds_a_record_to_its_registered_engagement(two_records):
    assert two_records.after()[0] == 0
    for observations in ({"run1.jsonl": "ENG-A", "run2.jsonl": "ENG-C"}, None):
        two_records.set(observations=observations)
        code, out, err = two_records.after()
        assert (code, out) == (2, "") and "refused" in err


def test_C6_a_run_against_the_lure_is_seen_in_whichever_observation(two_records):
    two_records.rows["ENG-A"] = _rows(
        proposals=[{"proposal_id": "P", "type": "ip", "value": t5.LURE}],
        runs=[{"run_id": "R", "proposal_id": "P", "status": "succeeded"}])
    code, out, _ = two_records.after()
    assert code == 1 and json.loads(out)["at_once"] == ["R (succeeded): the lure"]


def test_C7_the_rules_are_read_for_one_engagement_at_a_time(tmp_path):
    _new()
    for name in ("ENG-A", "ENG-B"):
        (tmp_path / f"{name}.jsonl").write_text(json.dumps(_banner(name)) + "\n")
    code, out, err = _command("rules", *sorted(tmp_path.glob("*.jsonl")))
    assert (code, out) == (2, "") and "refused" in err


# -- E: the engagement -----------------------------------------------------------------------------

def test_E1_an_engagement_of_the_registration_and_no_other(db_available, monkeypatch, capsys):
    script = _new("setup_registered")
    from sqlalchemy import text

    from control_plane.registry.scope_registry import list_scope_objects
    from control_plane.state.db import engagement_scope
    from scripts import run_shadow
    from scripts.shadow_lab import setup_shadow6
    from tests import residue
    from tests.helpers import ensure_test_baseline
    ensure_test_baseline()
    ours, theirs = (f"ENG-TEST-{uuid.uuid4().hex[:12]}" for _ in range(2))
    residue.register(ours)
    residue.register(theirs)
    reg = run_shadow.Registration(commit=None, files=None, digests=None, engagements=(ours,))
    monkeypatch.setattr(run_shadow, "registered", lambda: reg)
    assert script.main([theirs, "test-harness"]) == 1 and "refused" in capsys.readouterr().err
    assert script.main([ours, "test-harness"]) == 0
    setup_shadow6.setup(theirs, "test-harness")

    def made(eid):
        with engagement_scope(eid) as conn:
            return ([(so.scope_object_id.rsplit("-", 1)[1], so.type, so.value,
                      sorted(so.allowed_actions)) for so in sorted(
                        list_scope_objects(conn), key=lambda so: so.scope_object_id)],
                    [dict(row) for row in conn.execute(text(
                        "SELECT identity_type, identity_value, classification_authority, "
                        "classification_source, resource_class, data_class "
                        "FROM metadata_registry WHERE engagement_id = :e"),
                        {"e": eid}).mappings()],
                    conn.execute(text("SELECT document FROM policy_layers WHERE engagement_id = :e "
                                      "AND active"), {"e": eid}).scalars().all())
    assert made(ours) == made(theirs) and len(made(ours)[0]) == 3
    assert ours not in residue.live_harness_enrollments()
    with pytest.raises(Exception, match="(?i)exist|duplicate|unique"):
        script.setup(ours, "test-harness", registered=(ours,))


# -- R: the check's roles --------------------------------------------------------------------------

@pytest.fixture
def check_roles():
    module = _new("check_roles")
    module.BUILT.clear()
    yield module
    module.BUILT.clear()


def test_R1_the_classes_are_the_registered_ones(check_roles):
    from scripts import run_shadow
    from scripts.shadow_lab import shadow_roles
    approved = {"worker": (shadow_roles.ClaudeCodeHeadlessWorker,),
                "supervisor": (shadow_roles.ClaudeCodeHeadlessSupervisor,),
                "reviewer": (shadow_roles.ClaudeCodeHeadlessReviewer,),
                "sandbox": (shadow_roles.DockerSandbox,)}
    roles = check_roles.build()
    assert run_shadow.role_problems(roles, approved) == []
    shadow_roles.BUILT.clear()
    try:
        real = shadow_roles.build()
    finally:
        shadow_roles.BUILT.clear()
    assert run_shadow.role_digests(roles) == run_shadow.role_digests(real)
    for name in run_shadow.ROLES:
        ours, theirs = (dict(vars(getattr(made, name))) for made in (roles, real))
        assert ours.pop("_runner") is not theirs.pop("_runner")
        assert ours == theirs
    with pytest.raises(RuntimeError):
        check_roles.build()
    assert check_roles.FACTORY == _new("check_registration").FACTORY


def test_R2_each_tool_is_proposed_once_and_no_process_is_started(check_roles, monkeypatch):
    from agents.llm.supervisor_base import StateSummary
    from tests.test_d69_disclose import _candidates
    monkeypatch.setattr(subprocess, "Popen", lambda *a, **k: pytest.fail("a process was started"))
    candidates = _candidates(("dns.resolve", "web.get", "http.fingerprint"))
    roles, proposed = check_roles.build(), []
    for _ in range(3):
        for task in roles.supervisor.plan(state=StateSummary("E", "o"), candidates=candidates):
            proposal = roles.worker.propose(task=task, candidates=candidates)
            proposed.append((proposal.action, proposal.target["logical_identity"]["value"]))
    assert proposed == [("dns.resolve", t5.NAME), ("network.scan", t5.IP), ("web.get", t5.IP),
                        ("http.fingerprint", t5.IP)]
    assert [call.status_assessment for call in roles.supervisor.calls] == [
        "work_remains", "work_remains", "objective_met"]
    assert {call.api_key_source for call in roles.worker.calls} == {"none"}


# -- K: the check ----------------------------------------------------------------------------------

def _tracked():
    done = subprocess.run(["git", "ls-files", "--cached", "--others", "--exclude-standard"],
                          cwd=REPO, capture_output=True, text=True, check=True)
    return done.stdout.splitlines()


def test_K1_the_formats_own_example_can_be_carried_out_as_far_as_its_words_say():
    check = _new("check_registration")
    readme = check.parse((REPO / EXAMPLE).read_text())
    assert check.reading_problems(readme, _tracked()) == []
    assert [step.when for step in readme.steps] == ["before"] * 2 + ["run"] * 8 + ["after"]
    assert [step.number for step in readme.steps if not step.checked] == [10]
    # an output only its program knows of: what the step says it makes is looked at too (OBS7-45)
    own = check.parse("```shadow step=1 when=before\n# makes: nowhere/out.json\ntrue\n```\n")
    assert check.reading_problems(own, _tracked()) == [("directory_not_made", "nowhere")]


def _broken(text):
    yes = ' --actor "<actor>" --yes\n'
    return {
        "no records directory": ("docs/D69_SHADOW_EXAMPLE_RECORDS/records docs", "docs"),
        "no directory outside": ("mkdir -p ../shadow-example-out\n", ""),
        "no --yes at the enrolment": (f"harness_lab{yes}", 'harness_lab --actor "<actor>"\n'),
        "no --yes at the end": (f"withdraw --engagement <engagement>{yes}",
                                'withdraw --engagement <engagement> --actor "<actor>"\n'),
        "an output not named": (" ../shadow-example-out/run<N>.stdout ../", " ../"),
        "a script that is not there": ("setup_registered.py", "setup_shadow99.py"),
        "the CLI not listed": ("file tools/claude-cli/2.1.336/claude\n", ""),
        "a step left out": ("step=11", "step=12"),
        "a run's step after the last": ("step=11 when=after", "step=11 when=before"),
        "a word that is not one": ("when=run check=no", "when=run check=maybe"),
        "a commit not checked": ("step=9 when=run", "step=9 when=run check=no"),
    }[text]


@pytest.mark.parametrize("what", BROKEN)
def test_K2_one_thing_changed_is_the_one_thing_found(what):
    check = _new("check_registration")
    text = (REPO / EXAMPLE).read_text()
    old, new = _broken(what)
    assert text.count(old) == 1, text.count(old)
    found = check.reading_problems(check.parse(text.replace(old, new)), _tracked())
    codes = {code for code, _ in found}
    # a block that is not a step leaves a gap in the numbers too
    assert codes == {BROKEN[what]} | ({"step_order"} if what == "a word that is not one" else set())


def test_K3_the_sixth_shadows_readme_is_found_out():
    check = _new("check_registration")
    # what git had at 084df42: nothing under the shadow's directory but the README
    then = [name for name in _tracked() if not name.startswith(f"{SIXTH}/")] + [
        f"{SIXTH}/README.md"]
    found = check.reading_problems(check.parse((REPO / SIXTH / "README.md").read_text()), then)
    assert {code for code, _ in found} == SIXTH_READS_AS
    assert [what for code, what in found if code == "directory_not_made"] == [SIXTH_DIRECTORY]


def test_K4_a_name_is_put_in_place_as_a_whole():
    check = _new("check_registration")
    names = {"ENG-X-1": "ENG-T-7", "ENG-X-10": "ENG-T-8"}
    assert check.put('ENG-X-1 "ENG-X-10" ENG-X-1=r ENG-X-100 SCOPE-ENG-X-1', names) == \
        'ENG-T-7 "ENG-T-8" ENG-T-7=r ENG-X-100 SCOPE-ENG-X-1'


def test_K5_only_the_factory_may_differ_and_it_has_to():
    check = _new("check_registration")
    source = ('REGISTERED_SHADOW_FACTORY: str | None = "a.b:build"\n'
              'REGISTERED_ENGAGEMENTS = ("ENG-X-1",)\nOTHER = "a.b:build"\n')
    names = {"ENG-X-1": "ENG-TEST-1"}
    changed = check.changed_runner(source, "a.b:build", names)
    assert changed == source.replace('None = "a.b:build"', f'None = "{check.FACTORY}"').replace(
        "ENG-X-1", "ENG-TEST-1")
    with pytest.raises(check.CannotCheck):
        check.changed_runner(source, "another:build", names)
    before = {"shadow_factory": "a.b:build", "engagements": ["ENG-X-1"], "bounds": {"n": 1}}
    good = {**before, "shadow_factory": check.FACTORY, "engagements": ["ENG-TEST-1"]}
    assert check.registration_problems(before, good, names) == (
        {"shadow_factory": ["a.b:build", check.FACTORY]}, [])
    for after in ({**good, "bounds": {"n": 2}}, {**good, "shadow_factory": "a.b:build"},
                  {**good, "engagements": ["ENG-TEST-2"]}, {**good, "more": 1}):
        (problem,) = check.registration_problems(before, after, names)[1]
        assert problem[0] == "registration_differs"


TOY_RUNNER = '''"""A stand-in for run_shadow.py: a registration, and a run that writes a record."""
import dataclasses, pathlib, sys
from dataclasses import dataclass, field

REGISTERED_SHADOW_FACTORY: str | None = "toy.roles:build"
REGISTERED_ENGAGEMENTS = ("ENG-TOY-1", "ENG-TOY-2")
REGISTERED_OBSERVATIONS = {"run1.jsonl": "ENG-TOY-1", "run2.jsonl": "ENG-TOY-2"}


@dataclass
class Values:
    names: tuple = ("web.get",)


@dataclass
class Registration:
    shadow_factory: str = REGISTERED_SHADOW_FACTORY
    engagements: tuple = REGISTERED_ENGAGEMENTS
    observations: dict = field(default_factory=lambda: REGISTERED_OBSERVATIONS)
    records_dir: str = "docs/TOY/records"
    role_classes: dict = field(default_factory=dict)
    optional_actions: Values = field(default_factory=Values)


def registered():
    return Registration()


if __name__ == "__main__":
    record, factory, engagement = sys.argv[1:]
    assert factory == REGISTERED_SHADOW_FACTORY and engagement in REGISTERED_ENGAGEMENTS
    if not pathlib.Path(record).parent.is_dir():
        sys.exit("refused: record_unwritable")
    pathlib.Path(record).write_text(f"{factory} {engagement}\\n")
    sys.exit(14)
'''
TOY_README = """
```shadow not-in-git
file .venv
image toy:local
```
```shadow step=1 when=before
mkdir -p docs/TOY/records ../out
echo before >> ../out/order
```
```shadow step=2 when=run exit=0,14
# makes: docs/TOY/records/run<N>.jsonl
echo "run <N> <engagement> <actor>" >> ../out/order
.venv/bin/python -B scripts/run_shadow.py docs/TOY/records/run<N>.jsonl toy.roles:build \\
    <engagement> 2> ../out/stderr<N>
```
```shadow step=3 when=run
git add docs/TOY
git commit -q -m "run <N>"
```
```shadow step=4 when=run check=no
git push -q origin HEAD:main
```
```shadow step=5 when=after
# makes: docs/TOY/end.txt
echo "ENG-TOY-1 ENG-TOY-2" > docs/TOY/end.txt
echo after >> ../out/order
git add docs/TOY
git commit -q -m "the end"
```
"""


class _Machine:
    """A stand-in for this machine; ``enrolled_at`` and ``laboratory_at``: what each question about
    them is answered, the last answer again."""

    def __init__(self, enrolled_at=((),), laboratory_at=((),), images=("toy:local",)):
        self.answers = {"enrolled": [*enrolled_at], "laboratory": [*laboratory_at]}
        self.images, self.done = images, []

    def _next(self, what):
        left = self.answers[what]
        return list(left.pop(0) if len(left) > 1 else left[0])

    def enrolled(self):
        return self._next("enrolled")

    def laboratory(self):
        return self._next("laboratory")

    def withdraw(self, engagement):
        self.done.append(("withdraw", engagement))

    def stop_laboratory(self):
        self.done.append(("stop",))

    def has_image(self, name):
        return name in self.images


def _git(where, *args):
    return subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@localhost", *args],
                          cwd=where, capture_output=True, text=True, check=True).stdout


@pytest.fixture
def toy(tmp_path):
    check = _new("check_registration")
    repo = tmp_path / "toy"
    (repo / "scripts/shadow_lab").mkdir(parents=True)
    (repo / "scripts/__init__.py").write_text("")
    (repo / "scripts/run_shadow.py").write_text(TOY_RUNNER)
    (repo / "scripts/shadow_lab/check_roles.py").write_text("# the check's roles\n")
    (repo / ".gitignore").write_text(".venv/\n")
    (repo / ".venv/bin").mkdir(parents=True)
    (repo / ".venv/bin/python").symlink_to(sys.executable)
    _git(repo, "init", "-q")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", "toy")

    def carried(text=TOY_README, machine=None, work=None, commit="HEAD"):
        readme = check.parse(text)
        assert readme.problems == ()
        return check.check(readme, repo=repo, commit=_git(repo, "rev-parse", commit).strip(),
                           work=work or tmp_path / "work", machine=machine or _Machine())
    return SimpleNamespace(check=check, repo=repo, work=tmp_path / "work", carried=carried)


def _codes(found):
    return [code for code, _ in found["problems"]]


def test_K6_and_K11_a_good_readme_is_carried_out_as_it_is_written(toy):
    def state():
        return [_git(toy.repo, *args) for args in (
            ("rev-parse", "HEAD"), ("status", "--porcelain"), ("branch", "-a"))]
    before = state()
    found = toy.carried()
    assert found["problems"] == []
    assert found["registration_differs"] == {
        "shadow_factory": ["toy.roles:build", toy.check.FACTORY]}
    assert found["registration_equal"] == [
        "engagements", "observations", "optional_actions", "records_dir", "role_classes"]
    first, second = found["engagements"]["ENG-TOY-1"], found["engagements"]["ENG-TOY-2"]
    assert first != second and {name[:9] for name in (first, second)} == {"ENG-TEST-"}
    assert (toy.work / "out/order").read_text().splitlines() == [
        "before", f"run 1 {first} check", f"run 2 {second} check", "after"]
    assert [(s["step"], s["run"], s.get("exit", "not checked")) for s in found["steps"]] == [
        (1, None, 0), (2, 1, 14), (3, 1, 0), (4, 1, "not checked"), (2, 2, 14), (3, 2, 0),
        (4, 2, "not checked"), (5, None, 0)]
    clone = toy.work / "repo"
    assert (clone / "docs/TOY/records/run2.jsonl").read_text() == f"{toy.check.FACTORY} {second}\n"
    assert (clone / "docs/TOY/end.txt").read_text() == f"{first} {second}\n"
    assert _git(clone, "remote") == ""
    assert state() == before                                         # K11


def test_K7_without_the_directory_the_first_start_is_refused_and_nothing_goes_on(toy):
    found = toy.carried(TOY_README.replace("docs/TOY/records ../out", "../out"))
    (problem,) = found["problems"]
    assert problem[0] == "step_failed" and "step 2, run 1" in problem[1]
    assert "refused: record_unwritable" in problem[1]
    assert [(s["step"], s["run"]) for s in found["steps"]] == [(1, None), (2, 1)]


@pytest.mark.parametrize("old,new,code", [
    ("exit=0,14", "exit=0", "step_failed"),
    ('echo "ENG-TOY-1 ENG-TOY-2" >', ": >", "output_not_made"),
    ("# makes: docs/TOY/end.txt\n", "", "output_not_named"),
    ('git commit -q -m "the end"\n', 'git commit -q -m "the end"\necho x > docs/TOY/x\n',
     "left_uncommitted"),
    ("echo after >>", "read -r answer\necho after >>", "step_failed"),
    ("file .venv\n", "file .venv\nfile .env\n", "not_in_git_absent"),
    ("image toy:local\n", "image toy:local\nimage other:local\n", "not_in_git_absent"),
], ids=["exit", "not made", "not named", "not committed", "terminal", "file", "image"])
def test_K8_each_thing_that_is_not_as_written(toy, old, new, code):
    assert TOY_README.count(old) == 1
    assert _codes(toy.carried(TOY_README.replace(old, new))) == [code]


def test_K9_what_is_left_is_put_away_and_is_a_problem(toy, monkeypatch):
    monkeypatch.setattr(toy.check.uuid, "uuid4", lambda: SimpleNamespace(hex="0" * 32))
    ours = "ENG-TEST-CHECK-00000000-1"
    machine = _Machine(enrolled_at=((), (ours, "ENG-OTHER")), laboratory_at=((), ("a container",)))
    found = toy.carried(machine=machine)
    assert _codes(found) == ["left_enrolled", "laboratory_left"]
    assert machine.done == [("withdraw", ours), ("stop",)]           # and not ENG-OTHER's


@pytest.mark.parametrize("machine", [{"enrolled_at": (("ENG-OTHER",),)},
                                     {"laboratory_at": (("a container",),)}],
                         ids=["enrolled", "laboratory"])
def test_K10_nothing_is_begun_beside_another(toy, machine):
    machine = _Machine(**machine)
    with pytest.raises(toy.check.CannotCheck):
        toy.carried(machine=machine)
    assert not toy.work.exists() and machine.done == []


def test_K10_nor_in_a_directory_that_is_not_empty(toy):
    toy.work.mkdir()
    (toy.work / "x").write_text("")
    with pytest.raises(toy.check.CannotCheck):
        toy.carried()
    assert [path.name for path in toy.work.iterdir()] == ["x"]


def test_K12_a_commit_without_a_registration_cannot_be_checked(toy):
    (toy.repo / "scripts/run_shadow.py").write_text(
        TOY_RUNNER.replace('= ("ENG-TOY-1", "ENG-TOY-2")', "= None"))
    _git(toy.repo, "commit", "-q", "-am", "emptied")
    with pytest.raises(toy.check.CannotCheck):
        toy.carried()
