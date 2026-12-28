"""Shared fixtures.

Tests connect as ``cyberorch_app`` — the same role the application uses. This
matters: §8.6 warns that RLS suites which connect as a privileged role pass
while production leaks, because the test role was never subject to the policies
in the first place.
"""

from __future__ import annotations

import contextlib
import os
import uuid
from types import MappingProxyType

import pytest
from sqlalchemy import text

from control_plane.config import load_dotenv
from control_plane.state.db import get_engine
from tests import enrolment_guard, residue
from tests.helpers import (
    EngagementManager,
    deactivate_global_layer,
    ensure_test_baseline,
    make_engagement,
)

# Credentials come from the environment or the gitignored .env that
# scripts/init_db.sh writes — never from a literal in the test suite.
load_dotenv()


def pytest_sessionstart(session):
    """D69-R36 (plan item 222): refuse the session, before any test, while an engagement that is
    not ENG-TEST-* is enrolled for the harness (tests/enrolment_guard.py)."""
    enrolment_guard.at_session_start(session)


@pytest.fixture(scope="session")
def db_available() -> bool:
    """Fail — do not skip — when the database is unreachable.

    Most of what this suite verifies (RLS, append-only grants, resolver
    precedence) only exists in the database. Skipping those tests turns a red
    run green while checking nothing, which is the §8.6 failure mode wearing a
    different hat. Set CYBERORCH_ALLOW_DB_SKIP=1 to opt into skipping in an
    environment that genuinely has no PostgreSQL.
    """
    try:
        with get_engine().connect() as conn:
            conn.execute(text("SELECT 1"))
    except Exception as exc:  # pragma: no cover - environment guard
        message = (
            f"PostgreSQL not reachable ({exc}).\n"
            "Run scripts/init_db.sh first. These tests assert database-enforced "
            "security properties and are not meaningful without it."
        )
        if os.environ.get("CYBERORCH_ALLOW_DB_SKIP") == "1":
            pytest.skip(message)
        pytest.fail(message, pytrace=False)
    return True


@pytest.fixture(scope="session", autouse=True)
def _nothing_is_left_behind(request):
    """Compare the world after the session with the world before it (tests/residue.py).

    Set up first and torn down last -- ``_a_global_baseline_exists`` asks for it, so the baseline
    this session published has been retired by the time the comparison is made. A failure here is
    an ERROR at the end of the run: the run does not pass while it is true.
    """
    try:
        before = residue.snapshot()
    except Exception:  # pragma: no cover - no database; db_available reports it
        yield
        return
    yield
    found = residue.leftovers(before)
    rows = residue.close_session_rows(before)
    reporter = request.config.pluginmanager.get_plugin("terminalreporter")
    capture = request.config.pluginmanager.get_plugin("capturemanager")
    lines = []
    if found.networks_removed:
        lines.append(f"residue: removed {len(found.networks_removed)} sandbox network(s) the "
                     f"session left behind (the sandbox keeps one per allowlist by design)")
    if rows.proposals or rows.runs:
        lines.append(f"residue: closed {sum(rows.proposals.values())} stuck proposal(s) "
                     f"{dict(sorted(rows.proposals.items()))} and {rows.runs} in-flight run(s) the "
                     f"session left in {rows.engagements} engagement(s) it created, by test file:")
        lines += rows.table()
    if residue.CLOSED_AT_TEST_END:
        top = sorted(residue.CLOSED_AT_TEST_END.items(), key=lambda kv: -kv[1])
        total = sum(residue.CLOSED_AT_TEST_END.values())
        lines.append(f"residue: {total} stuck row(s) were closed "
                     f"at the end of the test that made them, in {len(top)} file(s): "
                     + ", ".join(f"{f.removeprefix('tests/')} {n}" for f, n in top[:6])
                     + (" ..." if len(top) > 6 else ""))
    if residue.WITHDRAWN_AT_TEST_END:
        top = sorted(residue.WITHDRAWN_AT_TEST_END.items(), key=lambda kv: -kv[1])
        total = sum(residue.WITHDRAWN_AT_TEST_END.values())
        lines.append(f"residue: {total} scheduler enrollment(s) were withdrawn at the end of the "
                     f"test that made them, in {len(top)} file(s): "
                     + ", ".join(f"{f.removeprefix('tests/')} {n}" for f, n in top[:6]))
    if reporter is not None and lines:
        # (written past the capture of the fixture's teardown, so that a passing run shows it too)
        with capture.global_and_fixture_disabled() if capture else contextlib.nullcontext():
            for line in lines:
                reporter.write_line(line)
    if found.failures() or rows.failures():
        pytest.fail("the test session left state behind:\n  "
                    + "\n  ".join(found.failures() + rows.failures()), pytrace=False)


#: D68 S3. When set to ``1`` the whole suite runs with ``task_relation_enforce`` on for every policy
#: input it builds -- the CI step that proves the callers of ``propose_action`` are classified
#: right (design note section 12): a test that needs ALLOW and has no task turns red, a DENY or a
#: HUMAN_APPROVAL fixture does not. A test-only seam: no product module reads this variable
#: (``tests/test_plan_fit_structure.py``).
ENFORCE_ENV = "CYBERORCH_TEST_TASK_RELATION_ENFORCE"


@pytest.fixture(scope="session", autouse=True)
def _task_relation_enforcement_when_asked():
    if os.environ.get(ENFORCE_ENV) != "1":
        yield
        return
    from control_plane.api import function_api

    real = function_api.build_policy_input

    def enforcing(*args, **kwargs):
        policy_input = real(*args, **kwargs)
        policy_input["policy"]["task_relation_enforce"] = True
        policy_input["policy"]["goal_fit_enforce"] = True
        return policy_input

    patch = pytest.MonkeyPatch()
    patch.setattr(function_api, "build_policy_input", enforcing)
    yield
    patch.undo()


@pytest.fixture
def q1_class_store_live():
    """Ask for the real class store (D68 DP-15): the record of each Q1 call and the exit rule.

    Without it, ``propose_action`` does not write them (the autouse fixture below). The tables are
    global and the runtime role cannot delete from them, so a suite that ran the rule on its own
    fixtures -- twenty validators made to fail, on ``network.scan`` -- would take that class out of
    the list for every test after it, and for the next run on the same database. The tests of the
    rule use their own class names, and ask for this."""
    yield


@pytest.fixture(autouse=True)
def _q1_class_record_is_off_unless_asked(request, monkeypatch):
    if "q1_class_store_live" in request.fixturenames:
        return
    from control_plane.api import function_api

    monkeypatch.setattr(function_api, "_review_class", lambda goal_fit, action: None)


#: What a test sees of ``approval_registration.REGISTERED`` (D69-APPROVE, plan item 309).
NO_APPROVALS = MappingProxyType({})


@pytest.fixture
def approvals_as_registered():
    """Ask for the program's own registration of approvals, as its file has it.

    Without it a test sees an empty one (the autouse fixture below) and hands in its own: a shadow
    that is registered must not decide what a test of the runner, the document or the ledger sees.
    For the tests *about* the program's own registration and defaults, and for no other;
    ``tests/test_approval_isolation.py`` has the closed list of them."""
    yield


@pytest.fixture(autouse=True)
def _no_approvals_are_registered(request, monkeypatch):
    """Of this process and of one test at a time: the program has nothing that does it."""
    if "approvals_as_registered" in request.fixturenames:
        return
    from control_plane.api import approval_registration

    monkeypatch.setattr(approval_registration, "REGISTERED", NO_APPROVALS)


@pytest.fixture
def switch_as_published(monkeypatch):
    """Opt a test out of the enforcement seam: the switch is exactly what its policy says.

    For the tests *about* the switch -- "with it off, the relation changes nothing", "approved while
    it was off, dispatched with it on" -- which cannot say what they mean while every policy input
    is forced on. Not for anything else: ``tests/test_plan_fit_structure.py`` lists the modules that
    may ask for it, so a test that wants out of the enforced run for another reason has to be seen
    asking, in review, by name."""
    from control_plane.api import function_api
    from control_plane.policy.engine import build_policy_input

    monkeypatch.setattr(function_api, "build_policy_input", build_policy_input)


@pytest.fixture(autouse=True)
def _each_test_finishes_what_it_started():
    """The engagements a test made have their stuck proposals and in-flight runs closed when it
    ends (tests/residue.py). Taken after the module- and session-scoped fixtures exist, so those
    engagements, which later tests still use, are not closed early. What this does not reach is
    counted at the session end, per file, against ``FILE_CAP``."""
    before = set(residue.CREATED)
    enrolled_before = residue.live_enrollments()
    yield
    made = residue.CREATED - before
    if made:
        residue.finish_test(made)
    residue.finish_test_enrollments(enrolled_before)


@pytest.fixture(scope="session", autouse=True)
def _a_global_baseline_exists(_nothing_is_left_behind):
    """``create_engagement`` refuses when no global baseline is in force (5.20, D54), so a
    session that makes engagements needs one. Ensured once, for the whole session, and retired
    afterwards only if this session published it. Skipped when there is no database: tests that
    need one fail through ``db_available`` with the better message."""
    try:
        with get_engine().connect() as conn:
            conn.execute(text("SELECT 1"))
    except Exception:  # pragma: no cover - environment guard, reported by db_available
        yield
        return
    published = ensure_test_baseline()
    yield
    if published is not None:
        deactivate_global_layer(published, actor="test-session-teardown")


@pytest.fixture(autouse=True)
def _reconciler_test_rows_are_closed_out():
    """Stuck rows the reconciler's tests made are moved to a terminal stage when the test ends, so
    a development database does not fill up with them (tests/reconciler_support.py)."""
    yield
    from tests.reconciler_support import close_touched
    close_touched()


@pytest.fixture
def engagement_id(db_available) -> str:
    """Create a throwaway engagement and return its id."""
    eid = f"ENG-TEST-{uuid.uuid4().hex[:12]}"
    make_engagement(eid)
    return eid



@pytest.fixture
def registry(engagement_id) -> EngagementManager:
    return EngagementManager(engagement_id)


@pytest.fixture
def engagement_factory(db_available):
    """Build additional engagements on demand, each with its own manager.

    The ``engagement_id`` fixture gives a test one engagement, which is what
    almost every test wants. Anything asserting an *isolation* property needs
    two — a second engagement to be excluded from — and a test that fabricates
    the second one by hand tends to skip the parts that make the first one real.
    """
    def make() -> tuple[str, EngagementManager]:
        eid = f"ENG-TEST-{uuid.uuid4().hex[:12]}"
        make_engagement(eid)
        return eid, EngagementManager(eid)
    return make
