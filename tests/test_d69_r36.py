"""D69-R36 (plan item 222): a test session is refused, before any test, while an engagement whose
id is not ``ENG-TEST-*`` is enrolled for the harness.

Plan item 218: a local run made while ENG-SHADOW-LAB-2 was enrolled wrote a task into it. The rule
of item 222 is code in ``tests/enrolment_guard.py``, called by ``tests/conftest.py``'s
``pytest_sessionstart``. The cells that need a session run one in a subprocess: a directory with one
dummy test and a conftest that gives the reader (G1b, G2, G4), or the group runner's own call on
the suite's files with the real ``tests/conftest.py`` and the reader replaced by a ``-p`` plugin
(G6). G5 reads the real database. No engagement is enrolled by any cell. Imports of what this
change adds are made inside the tests, so that before the change each cell fails on its own.
"""

from __future__ import annotations

import importlib
import os
import subprocess
import sys
from pathlib import Path

import pytest
from sqlalchemy import event, text
from sqlalchemy.exc import DBAPIError

from tests import residue

ROOT = Path(__file__).resolve().parents[1]

# BEGIN PREREGISTERED
# (plan item 222; written before the module, not to be changed after it)
#
# Rules only. MODULE's ``non_test_enrolments(ids) -> tuple[str, ...]`` returns every id that does
# not begin with PREFIX (case-sensitive, the whole prefix with its hyphen). MODULE's
# ``at_session_start(session, read=None)`` is called by tests/conftest.py's pytest_sessionstart,
# before collection: ``read()`` gives the enrolled ids (by default MODULE's ``read_live()``: the
# live rows of harness_enrolment of any purpose, through SELECT statements only, in a read-only
# transaction); a non-test id ends the session with a non-zero status, before any test, with a
# message naming the id and PLAN_ITEM; a connection error raised by ``read()`` lets the session go
# on, with one line naming PLAN_ITEM.
MODULE = "tests.enrolment_guard"
PREFIX = "ENG-TEST-"
PLAN_ITEM = "plan item 222"
#: the group runner's call (plan item 222, step 0): no xdist, no -k, a list of files or directories
RUNNER = ("-B", "-m", "pytest", "-q", "-p", "no:cacheprovider", "-rfE")
#: a test file of the suite that needs no database, and two of the runner's directory arguments
FILE_ARGS = ("tests/test_provenance_readings.py",)
DIR_ARGS = ("tests/fixtures", "tests/residue_probe")
#
# | id  | situation                                               | expected                      |
# |-----|---------------------------------------------------------|-------------------------------|
# | G1a | non_test_enrolments of ENG-TEST-* ids only; of ()       | ()                            |
# | G1b | a session (one dummy test; its conftest calls           | exit 0; the dummy test ran    |
# |     | at_session_start) whose read() gives ENG-TEST-* ids only|                               |
# | G2  | non_test_enrolments(("ENG-TEST-a1", "ENG-R36-X")); the  | ("ENG-R36-X",); the session   |
# |     | same session whose read() gives both                    | exits non-zero, its output    |
# |     |                                                         | names ENG-R36-X and PLAN_ITEM,|
# |     |                                                         | the dummy test did not run    |
# | G3  | "ENG-TEST", "eng-test-x", "XENG-TEST-1", ""             | each non-test: (id,)          |
# | G4  | the session whose read() raises a connection error:     | exit 0; the dummy test ran;   |
# |     | sqlalchemy OperationalError; ConnectionRefusedError     | one output line names         |
# |     |                                                         | PLAN_ITEM                     |
# | G5  | the real database: read_live()                          | every statement it sends is a |
# |     |                                                         | SELECT, one reads             |
# |     |                                                         | harness_enrolment; its        |
# |     |                                                         | transaction refuses a write   |
# |     |                                                         | (SQLSTATE 25006); the result  |
# |     |                                                         | is the live rows              |
# | G6a | RUNNER on FILE_ARGS, the real tests/conftest.py, read   | exit non-zero, the output     |
# |     | replaced (-p plugin) to give "ENG-R36-G6"               | names ENG-R36-G6; no test ran |
# | G6b | the same on DIR_ARGS                                    | the same                      |
# | G6c | RUNNER on FILE_ARGS, read replaced to give ENG-TEST-*   | exit 0; the log's first line  |
# |     | only; a log of each read() and each test's setup        | is the read, tests follow     |
# END PREREGISTERED


def _guard():
    return importlib.import_module(MODULE)


# -- a session of one dummy test (G1b, G2, G4) -----------------------------------------------------

DUMMY_CONFTEST = '''
import os

from tests import enrolment_guard


def _read():
    mode = os.environ["R36_READ"]
    if mode == "operational":
        from sqlalchemy.exc import OperationalError
        raise OperationalError("SELECT 1", {}, ConnectionRefusedError("refused"))
    if mode == "refused":
        raise ConnectionRefusedError("refused")
    return tuple(x for x in mode.split(",") if x)


def pytest_sessionstart(session):
    enrolment_guard.at_session_start(session, read=_read)
'''
DUMMY_TEST = '''
import os
from pathlib import Path


def test_dummy():
    Path(os.environ["R36_MARK"]).write_text("ran")
'''


def _dummy_session(tmp_path: Path, read: str) -> tuple[subprocess.CompletedProcess, Path]:
    where = tmp_path / "session"
    where.mkdir()
    (where / "conftest.py").write_text(DUMMY_CONFTEST)
    (where / "test_dummy.py").write_text(DUMMY_TEST)
    mark = tmp_path / "ran.txt"
    env = {**os.environ, "PYTHONPATH": str(ROOT), "PYTHONDONTWRITEBYTECODE": "1",
           "R36_READ": read, "R36_MARK": str(mark)}
    done = subprocess.run([sys.executable, *RUNNER, str(where)], cwd=where, env=env,
                          capture_output=True, text=True, timeout=300)
    return done, mark


# -- the runner's call on the suite, the reader replaced (G6) --------------------------------------

PLUGIN = '''
import os

from tests import enrolment_guard


def _log(line):
    with open(os.environ["R36_LOG"], "a") as f:
        f.write(line + "\\n")


def _read():
    _log("read")
    return tuple(x for x in os.environ["R36_IDS"].split(",") if x)


enrolment_guard.read_live = _read


def pytest_runtest_setup(item):
    _log("test " + item.nodeid)
'''


def _runner(tmp_path: Path, ids: str, args: tuple[str, ...]):
    (tmp_path / "r36_reader_plugin.py").write_text(PLUGIN)
    log = tmp_path / "log.txt"
    env = {**os.environ, "PYTHONPATH": str(tmp_path), "PYTHONDONTWRITEBYTECODE": "1",
           "R36_IDS": ids, "R36_LOG": str(log)}
    done = subprocess.run([sys.executable, *RUNNER, "-p", "r36_reader_plugin", *args], cwd=ROOT,
                          env=env, capture_output=True, text=True, timeout=600)
    lines = log.read_text().splitlines() if log.exists() else []
    return done, lines


def _out(done: subprocess.CompletedProcess) -> str:
    return done.stdout + done.stderr


# -- the cells ------------------------------------------------------------------------------------


def test_G1a_only_test_ids_are_no_non_test_enrolment():
    guard = _guard()
    assert guard.non_test_enrolments(("ENG-TEST-1", "ENG-TEST-abc", "ENG-TEST-RESIDUE-0a")) == ()
    assert guard.non_test_enrolments(()) == ()


def test_G1b_a_session_with_only_test_enrolments_runs(tmp_path):
    _guard()
    done, mark = _dummy_session(tmp_path, "ENG-TEST-1,ENG-TEST-2")
    assert done.returncode == 0, _out(done)
    assert mark.read_text() == "ran"


def test_G2_a_non_test_enrolment_ends_the_session_before_any_test(tmp_path):
    guard = _guard()
    assert guard.non_test_enrolments(("ENG-TEST-a1", "ENG-R36-X")) == ("ENG-R36-X",)
    done, mark = _dummy_session(tmp_path, "ENG-TEST-a1,ENG-R36-X")
    assert done.returncode != 0, _out(done)
    assert "ENG-R36-X" in _out(done) and PLAN_ITEM in _out(done)
    assert not mark.exists()
    assert "passed" not in _out(done)


@pytest.mark.parametrize("engagement", ["ENG-TEST", "eng-test-x", "XENG-TEST-1", ""])
def test_G3_the_prefix_is_exact_and_case_sensitive(engagement):
    assert _guard().non_test_enrolments((engagement,)) == (engagement,)


@pytest.mark.parametrize("read", ["operational", "refused"])
def test_G4_a_connection_error_lets_the_session_go_on_with_one_line(tmp_path, read):
    _guard()
    done, mark = _dummy_session(tmp_path, read)
    assert done.returncode == 0, _out(done)
    assert mark.read_text() == "ran"
    assert len([line for line in _out(done).splitlines() if PLAN_ITEM in line]) == 1, _out(done)


def test_G5_the_real_read_sends_only_select_in_a_read_only_transaction(db_available):
    from control_plane.state.db import get_engine

    guard = _guard()
    sent: list[str] = []

    def record(conn, cursor, statement, parameters, context, executemany):
        sent.append(statement)

    engine = get_engine()
    event.listen(engine, "before_cursor_execute", record)
    try:
        got = guard.read_live()
    finally:
        event.remove(engine, "before_cursor_execute", record)
    assert sent, "read_live sent no statement"
    assert all(s.lstrip().upper().startswith("SELECT") for s in sent), sent
    assert any("harness_enrolment" in s for s in sent), sent
    assert set(got) == set(residue.live_harness_enrollments())
    with guard.read_only_connection() as conn:
        assert conn.execute(text("SHOW transaction_read_only")).scalar() == "on"
        with pytest.raises(DBAPIError) as caught, conn.begin_nested():
            conn.execute(text("INSERT INTO harness_enrolment (engagement_id, purpose, enrolled_by)"
                              " VALUES ('ENG-TEST-r36-none', 'harness_lab', 'r36')"))
        assert getattr(caught.value.orig, "sqlstate", "") == "25006"


@pytest.mark.parametrize("args", [FILE_ARGS, DIR_ARGS], ids=["G6a-files", "G6b-directories"])
def test_G6ab_the_runner_s_call_is_refused_before_any_test(tmp_path, args):
    _guard()
    done, log = _runner(tmp_path, "ENG-TEST-ok,ENG-R36-G6", args)
    assert done.returncode != 0, _out(done)
    assert "ENG-R36-G6" in _out(done) and PLAN_ITEM in _out(done)
    assert log == ["read"], log
    assert "passed" not in _out(done)


def test_G6c_the_check_runs_before_the_first_test_of_the_runner_s_call(tmp_path):
    _guard()
    done, log = _runner(tmp_path, "ENG-TEST-ok", FILE_ARGS)
    assert done.returncode == 0, _out(done)
    assert log[0] == "read", log[:3]
    assert log.count("read") == 1
    assert len(log) > 1 and all(line.startswith("test tests/") for line in log[1:]), log[:3]
