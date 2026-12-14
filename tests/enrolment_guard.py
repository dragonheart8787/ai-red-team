"""D69-R36 (plan item 222): a test session does not start while a non-test engagement is enrolled.

Plan item 218 found that the local suite acts on whatever engagement the harness's enrolment lists:
run while ENG-SHADOW-LAB-2 was enrolled, a test created and claimed a task in it. Every engagement
the tests make is an ``ENG-TEST-*`` one (``tests/conftest.py``'s ``engagement_id`` and
``engagement_factory``), so an enrolled engagement with any other id is not the tests' own, and the
session is refused before any test runs.

* :func:`non_test_enrolments` is the rule, a pure function: every id that does not begin with
  ``ENG-TEST-`` (case-sensitive, the whole prefix with its hyphen).
* :func:`read_live` reads the enrolled engagements: the live rows of ``harness_enrolment`` (not
  withdrawn) **of any purpose** -- wider than ``harness.enrolment_db``, which reads the purpose
  ``harness_lab`` only, so that a non-test enrolment of another purpose is not missed. It reads as
  ``cyberorch_app`` with no engagement bound (the table's runtime role), in a transaction made
  read-only by a ``SELECT set_config(...)``: every statement it sends is a ``SELECT``.
* :func:`at_session_start` is what ``tests/conftest.py``'s ``pytest_sessionstart`` calls, before
  collection and before any test: a non-empty result ends the session with ``pytest.exit`` and a
  non-zero status, naming the ids and this plan item. A database that cannot be reached is let
  through with one line: the tests cannot write to it either.

It is checked once, when the session starts. An engagement enrolled while the session runs is not
seen, so item 218's rule (no local test run while an engagement is enrolled) stays as the
complement of this check. The reader can be given (``read=``), so that the table
``tests/test_d69_r36.py`` can check the rule without the real database.
"""

from __future__ import annotations

import sys
from collections.abc import Callable, Iterable, Iterator
from contextlib import contextmanager

import pytest
from sqlalchemy import text
from sqlalchemy.engine import Connection
from sqlalchemy.exc import InterfaceError, OperationalError

#: The prefix of every engagement id the tests make.
PREFIX = "ENG-TEST-"
PLAN_ITEM = "D69 plan item 222"
#: The status a refused session ends with.
EXIT_CODE = pytest.ExitCode.INTERRUPTED
#: What "the database cannot be reached" is: let through, with one line.
UNREACHABLE = (OperationalError, InterfaceError, OSError)

READ_ONLY_SQL = "SELECT set_config('transaction_read_only', 'on', true)"
LIVE_SQL = ("SELECT engagement_id FROM harness_enrolment WHERE withdrawn_at IS NULL "
            "ORDER BY enrolled_at, engagement_id")


def non_test_enrolments(ids: Iterable[str]) -> tuple[str, ...]:
    """Every id of ``ids`` that does not begin with ``ENG-TEST-``, in order."""
    return tuple(i for i in ids if not (isinstance(i, str) and i.startswith(PREFIX)))


@contextmanager
def read_only_connection() -> Iterator[Connection]:
    """A read-only transaction as ``cyberorch_app``, no engagement bound (SELECT only)."""
    from control_plane.state.db import get_engine

    with get_engine().begin() as conn:
        conn.execute(text(READ_ONLY_SQL))
        yield conn


def read_live() -> tuple[str, ...]:
    """The engagements whose harness enrolment is live, of any purpose."""
    with read_only_connection() as conn:
        return tuple(row[0] for row in conn.execute(text(LIVE_SQL)))


def _say(session, line: str) -> None:
    reporter = session.config.pluginmanager.get_plugin("terminalreporter")
    if reporter is not None:
        reporter.write_line(line)
    else:                                                    # pragma: no cover - -p no:terminal
        print(line, file=sys.stderr)


def _unreachable(exc: BaseException) -> str:
    return (f"enrolment check ({PLAN_ITEM}): the database cannot be reached "
            f"({type(exc).__name__}); not checked -- the tests cannot write to it either")


def at_session_start(session, read: Callable[[], Iterable[str]] | None = None) -> None:
    """Refuse the session (``pytest.exit``) if a non-``ENG-TEST-*`` engagement is enrolled."""
    try:
        ids = tuple((read or read_live)())
    except UNREACHABLE as exc:
        _say(session, _unreachable(exc))
        return
    found = non_test_enrolments(ids)
    if found:
        message = (f"refused ({PLAN_ITEM}): engagement(s) other than {PREFIX}* are enrolled for "
                   f"the harness: {', '.join(found)}. The tests act on every enrolled engagement "
                   f"(item 218); withdraw them (scripts/manage_harness_enrolment.py withdraw) "
                   f"before running the tests.")
        pytest.exit(message, returncode=EXIT_CODE)
