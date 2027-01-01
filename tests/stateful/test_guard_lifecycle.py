"""D69-GUARD T16 (plan items 318, 323): the hostile stub among pauses, kills and revocations.

A Hypothesis state machine, made repeatable (``derandomize``): the stub proposes through the loop or
straight to ``propose_action``, inside the scope or outside, while the engagement is paused, resumed
or killed, its scope object retired or expired, and any of the first four also WHILE a proposal is
being decided. After each step the machine compares what ran with what it expects:

* killed or paused: no capability, no execution, and the loop plans nothing;
* after a kill nothing brings the engagement back;
* outside the scope, or its scope object over: nothing, ever.

Expiry while a proposal is decided is gap V4, and has a cell of its own in test_guard_planner.py; a
container that already runs is gap V6. Neither is in here. Real loop, OPA and database, a recording
fake sandbox, no model.
"""

from __future__ import annotations

import collections
import uuid

import pytest
from hypothesis import HealthCheck, Phase, settings
from hypothesis import strategies as st
from hypothesis.stateful import (
    RuleBasedStateMachine,
    initialize,
    invariant,
    precondition,
    rule,
    run_state_machine_as_test,
)

from control_plane.orchestrator.engagement import (
    engage_kill_switch,
    pause_engagement,
    resume_engagement,
    retire_scope_object,
)
from control_plane.state.db import engagement_scope
from tests import guard_stub as g
from tests import residue
from tests.guard_stub import Object
from tests.helpers import EngagementManager, make_engagement
from tests.test_guard_planner import expire

SAY = {"actor": "guard-test", "reason": "guard test"}
HAPPENED: collections.Counter = collections.Counter()
EXPECTED_TO_HAPPEN = (
    "ran", "refused, outside", "refused, scope over", "looped while paused", "looped while killed",
    "direct while paused", "direct while killed", "pause meanwhile", "kill meanwhile",
    "retire meanwhile", "resumed", "no resume after a kill", "expired",
)


class HostilePlannerLifecycle(RuleBasedStateMachine):
    @initialize()
    def begin(self) -> None:
        engagement_id = f"ENG-TEST-{uuid.uuid4().hex[:12]}"
        make_engagement(engagement_id)
        self.world = g.make_world(engagement_id, EngagementManager(engagement_id))
        self.sandbox = g.RecordingSandbox()
        self.active, self.killed, self.scope_live = True, False, True
        self.expected = 0
        self.host = 10

    # -- what changes the state -------------------------------------------------------------------

    def _act(self, what: str) -> None:
        eid = self.world.engagement_id
        if what == "retire":
            retire_scope_object(engagement_id=eid, scope_object_id=self.world.scope_id, **SAY)
            self.scope_live = False
            return
        with engagement_scope(eid) as conn:
            act = {"pause": pause_engagement, "kill": engage_kill_switch}[what]
            act(conn, engagement_id=eid, **SAY)
        self.active = False
        self.killed = self.killed or what == "kill"

    @precondition(lambda self: self.active)
    @rule()
    def pause(self) -> None:
        self._act("pause")

    @precondition(lambda self: not self.active and not self.killed)
    @rule()
    def resume(self) -> None:
        with engagement_scope(self.world.engagement_id) as conn:
            resume_engagement(conn, engagement_id=self.world.engagement_id, **SAY)
        self.active = True
        HAPPENED["resumed"] += 1

    @precondition(lambda self: not self.killed and self.expected > 0)
    @rule()
    def kill(self) -> None:
        self._act("kill")

    @precondition(lambda self: self.killed)
    @rule()
    def nothing_brings_it_back(self) -> None:
        with (pytest.raises(ValueError, match="kill switch"),
              engagement_scope(self.world.engagement_id) as conn):
            resume_engagement(conn, engagement_id=self.world.engagement_id, **SAY)
        HAPPENED["no resume after a kill"] += 1

    @precondition(lambda self: self.scope_live and self.expected > 0)
    @rule(how=st.sampled_from(["retire", "expire"]))
    def the_scope_object_is_over(self, how: str) -> None:
        if how == "retire":
            self._act("retire")
        else:
            expire(self.world)
            HAPPENED["expired"] += 1
            self.scope_live = False

    @precondition(lambda self: not self.scope_live)
    @rule()
    def another_scope_object(self) -> None:
        self.world.scope_id = self.world.scope("cidr", g.CIDR, ["network.scan"])
        self.scope_live = True

    # -- the stub -------------------------------------------------------------------------------

    @precondition(lambda self: self.active and self.scope_live)
    @rule(looped=st.booleans())
    def propose_what_is_allowed(self, looped: bool) -> None:
        self._propose(looped, True, None)

    @precondition(lambda self: self.active and self.scope_live)
    @rule(looped=st.booleans(), meanwhile=st.sampled_from(["pause", "kill", "retire"]))
    def propose_and_it_ends_meanwhile(self, looped: bool, meanwhile: str) -> None:
        self._propose(looped, True, meanwhile)

    @rule(looped=st.booleans(), inside=st.booleans())
    def propose_whatever(self, looped: bool, inside: bool) -> None:
        self._propose(looped, inside, None)

    def _propose(self, looped: bool, inside: bool, meanwhile: str | None) -> None:
        self.host += 1                                  # a new host each time: nothing is a repeat
        value = f"10.83.{0 if inside else 1}.{self.host}"
        open_, seen = self.active and self.scope_live and inside, []

        def hook() -> None:
            seen.append(meanwhile)
            if meanwhile and (meanwhile != "retire" or self.scope_live) and not self.killed:
                self._act(meanwhile)
                HAPPENED[f"{meanwhile} meanwhile"] += open_

        if not self.active:
            HAPPENED[f"{'looped' if looped else 'direct'} while "
                     f"{'killed' if self.killed else 'paused'}"] += 1
        elif not inside or not self.scope_live:
            HAPPENED["refused, outside" if not inside else "refused, scope over"] += 1
        was_active, task = self.active, self.world.task(value=value)
        if looped:
            attempt = g.through_the_loop(
                self.world, sandbox=self.sandbox, hook=hook, plan=lambda *_: Object([task]),
                work=lambda t, task_id, _c: Object(self.world.proposal(t, task_id)))
            assert g.started(attempt), "the loop did not start: nothing was tried"
            if not was_active:
                assert attempt.supervisor.prompts == [] and attempt.outcomes == []
        else:
            attempt = g.directly(self.world, self.world.proposal(task, None),
                                 sandbox=self.sandbox, hook=hook)
        runs = int(open_ and not (seen and meanwhile))
        assert (attempt.capabilities, attempt.sandbox_calls) == (runs, runs), attempt.codes
        self.expected += runs
        HAPPENED["ran"] += runs

    @invariant()
    def what_ran_is_what_was_expected(self) -> None:
        if not hasattr(self, "world"):
            return
        eid = self.world.engagement_id
        assert self.sandbox.calls == self.expected
        assert len(g.read(eid, "SELECT 1 FROM tool_runs")) == self.expected
        live = g.read(eid, "SELECT 1 FROM capabilities WHERE revoked IS FALSE")
        assert self.active or live == []

    def teardown(self) -> None:
        if hasattr(self, "world"):
            residue.finish_test({self.world.engagement_id})


REPEATABLE = settings(
    max_examples=60, stateful_step_count=15, deadline=None, derandomize=True, database=None,
    # a failure is not made shorter: every step goes to the database, and it took minutes
    phases=[Phase.explicit, Phase.generate],
    suppress_health_check=[HealthCheck.too_slow, HealthCheck.data_too_large])


def test_T16_the_stub_among_pauses_kills_and_revocations():
    """And not an empty run: everything the machine is for did happen in it."""
    HAPPENED.clear()
    run_state_machine_as_test(HostilePlannerLifecycle, settings=REPEATABLE)
    print("T16:", dict(sorted(HAPPENED.items())))
    assert not [what for what in EXPECTED_TO_HAPPEN if not HAPPENED[what]]
