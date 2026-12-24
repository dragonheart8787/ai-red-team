"""D69 H5c1: the real adapter of the loop's ports, over the test database (``harness/ports.py``).

:class:`LoopAdapter` is the one class that gives the ten methods of
:class:`~harness.ports.LoopPorts` their effect: it reads and writes the control plane through its
function API and runs the two roles it is given. The loop (``harness/loop.py``) decides *when*;
this decides *how*, and is the only module of the harness that names ``claim_task``,
``complete_task`` and ``propose_action`` (``tests/test_harness_task_source.py`` m2 allows exactly
this file to). It has no process entry, no lock and no signal handling: those are H5c2.

* **Every port opens its own connection** (``engagement_scope``: ``cyberorch_app``, bound to the
  one engagement) and closes it before it returns, on every path, including a raised one.
  Nothing is held between two port calls and nothing is shared between two ports. The only
  exception is ``take_snapshot``, which reads the evidence window **and** the registry candidates
  on one connection, so that both describe one moment. With the ledger switch on (D69-LEDGER,
  plan item 239: ``task_ledger``, off by default) ``plan`` also reads the engagement's ledger of
  system fields, on a read-only connection of its own (:func:`harness.task_ledger.ledger_of`),
  and hands it to the Supervisor as the state's tasks and decisions; off, it reads nothing more.
* **The candidates are read once per round**, by ``take_snapshot``
  (:func:`harness.registry_view.candidates_from_registry`, which applies the allowlist filter),
  and held in the snapshot it returns. ``plan`` and ``work`` use the snapshot's candidates; neither
  reads the registry. This module is the first and only caller of that function.
* **``live_tasks`` reads the three live states with a status filter** and asks for one more row
  than its limit. ``query_state`` has no offset, so the limit is not paged through; a read that
  comes back with more than the limit is refused with :class:`LiveTasksNotReadable` and never
  returned cut short. (The filter is in the SQL, before the limit: ``query_state``'s default is
  the first 50 tasks of any state, oldest first, and a page of old completed tasks would hide a
  queued one -- plan item 81.)
* **``propose`` carries the task the loop claimed.** A proposal with no task gets it; one that
  names another task is refused (``ValueError``, so the loop ends with code 12) before
  ``propose_action`` is called. The idempotency key is the loop's, passed through unchanged.
* **The sandbox and the reviewer are required.** ``propose_action`` builds a real
  ``DockerSandbox`` when it is given none, so an adapter without a sandbox is refused when it is
  built. The window size (``window_limit``) is required and has no default.

* **Optional actions** (D69-TOOLS T1, plan item 269: :mod:`harness.optional_actions`, none by
  default) widen the candidates and the two checks by name. A ``dns.resolve`` proposal goes to
  ``propose_action`` with the registered nameserver written into its target, over whatever it
  carried, with the registered allowlist, and in the action's own image
  (:func:`sandbox_for_action`); every other proposal goes as it did before. An
  ``http.fingerprint`` (T3, plan item 279) reads evidence ``work`` finds in this engagement
  (:func:`harness.source_evidence.source_of`): what the proposal carried under that
  name is dropped, and ``propose`` writes the id ``work`` found and no other.
* **What was refused is told to the Supervisor** (D69-DISCLOSE, plan item 287), when an optional
  action is on: ``plan`` puts into the state how many refusals of each kind there were for the
  engagement since the last plan that was not refused whole and did not fail. Closed values, kept in
  this object: another run knows nothing of them.

It writes nothing itself: every write goes through ``create_task`` (inside
:func:`harness.task_source.plan_and_create_tasks`), ``claim_task``, ``propose_action`` and
``complete_task``. It holds no SQL of its own except the reads those functions make.
"""

from __future__ import annotations

import copy
import dataclasses
from collections import Counter
from dataclasses import dataclass

from agents.base_agent import ProposedAction, ProposedTask
from agents.llm.supervisor_base import BaseSupervisor, RefusalRecord
from agents.llm.worker_base import BaseWorker, ScopeCandidate, WorkerCall
from control_plane.api.function_api import (
    claim_task,
    complete_task,
    propose_action,
    query_state,
)
from control_plane.orchestrator.engagement import get_engagement
from control_plane.orchestrator.run_proxy import RunProxy
from control_plane.policy.layers import load_effective_policy
from control_plane.state.db import engagement_scope
from harness.action_allowlist import (
    SIDE_PLAN,
    SIDE_PROPOSAL,
    SOURCE_EVIDENCE_KEY,
    RefusalCounter,
)
from harness.enrolment import EnrolmentReader
from harness.optional_actions import (
    DNS_RESOLVE,
    HTTP_FINGERPRINT,
    OFF,
    WEB_GET,
    OptionalActions,
    problems,
)
from harness.ports import LiveTask, PlannedTask, PlanResult, WorkResult
from harness.record_target import split_target
from harness.registry_view import candidates_from_registry, exact_targets_from_registry
from harness.round_snapshot import RoundSnapshot, build_state_summary, take_round_snapshot
from harness.source_evidence import source_of
from harness.task_ledger import ledger_of
from harness.task_source import RunTaskLedger, plan_and_create_tasks
from tool_gateway import registry
from tool_gateway.sandbox import DockerSandbox

#: The task states in which a task is still the loop's business: not yet finished.
LIVE_STATUSES = ("queued", "claimed", "running")

#: How many live tasks one engagement may hold before ``live_tasks`` refuses to answer.
LIVE_TASK_LIMIT = 200

#: The ``actor`` of the audit records the adapter's calls write.
ACTOR = "harness"


class LiveTasksNotReadable(RuntimeError):
    """More live tasks than the limit: the list cannot be returned whole, so it is not returned."""


@dataclass(frozen=True)
class LoopSnapshot:
    """What ``take_snapshot`` hands back: one round's evidence, the candidates read with it and the
    registered exact targets (plan item 281), which no role is shown."""

    engagement_id: str
    round: RoundSnapshot
    candidates: tuple[ScopeCandidate, ...]
    exact_targets: tuple[tuple[str, str], ...] = ()


def _positive_int(name: str, value: object) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise ValueError(f"{name} is a positive integer, not {value!r}")
    return value


def sandbox_for_action(action: str, sandbox: object) -> object:
    """``sandbox``, running ``action``'s own image when its adapter names one.

    Only a :class:`~tool_gateway.sandbox.DockerSandbox` has an image to choose; it is copied, never
    changed. A stand-in (a test's, the simulation's) is returned as it is, and so is a
    ``DockerSandbox`` for an adapter with no ``IMAGE`` (nmap)."""
    image = getattr(registry.adapter_for(action), "IMAGE", None)
    if image is None or not isinstance(sandbox, DockerSandbox) or sandbox.image == image:
        return sandbox
    chosen = copy.copy(sandbox)
    chosen.image = image
    return chosen


class LoopAdapter:
    """The ten ports, over the control plane's function API."""

    def __init__(
        self,
        *,
        enrolment: EnrolmentReader,
        supervisor: BaseSupervisor,
        worker: BaseWorker,
        reviewer: object,
        sandbox: object,
        objective: str,
        window_limit: int,
        live_task_limit: int = LIVE_TASK_LIMIT,
        actor: str = ACTOR,
        task_ledger: bool = False,
        optional_actions: OptionalActions = OFF,
    ) -> None:
        if sandbox is None:
            raise ValueError("a sandbox is required: propose_action builds a real one when it "
                             "is given none")
        if reviewer is None:
            raise ValueError("a reviewer is required")
        self._enrolment = enrolment
        self._supervisor = supervisor
        self._worker = worker
        self._reviewer = reviewer
        self._sandbox = sandbox
        self._objective = objective
        self._window_limit = _positive_int("window_limit", window_limit)
        self._live_task_limit = _positive_int("live_task_limit", live_task_limit)
        self._actor = actor
        if not isinstance(task_ledger, bool):
            raise ValueError(f"task_ledger is a bool, not {task_ledger!r}")
        self._task_ledger = task_ledger                 # D69-LEDGER, plan item 239
        self._ledger = RunTaskLedger()
        found = problems(optional_actions)              # D69-TOOLS T1, plan item 269
        if found:
            raise ValueError("; ".join(found))
        self._optional = optional_actions
        self._refusals = RefusalCounter(optional=optional_actions.names,
                                        web_ports=optional_actions.web_ports)
        self._tasks: dict[str, ProposedTask] = {}
        #: For each engagement, where in ``refusals.facts()`` its last usable plan began: what is
        #: before it was in that plan's prompt (plan item 287).
        self._told: dict[str, int] = {}
        #: The evidence ``work`` found for a task's http.fingerprint (T3, plan item 279).
        self._sources: dict[str, str] = {}

    @property
    def refusals(self) -> RefusalCounter:
        """What the planning step refused (``harness.action_allowlist``), for the caller."""
        return self._refusals

    # -- 1. enrolled --------------------------------------------------------------------------

    def enrolled(self) -> tuple[str, ...]:
        return tuple(self._enrolment.enrolled())

    # -- 2. accepts_work ----------------------------------------------------------------------

    def accepts_work(self, engagement_id: str) -> bool:
        with engagement_scope(engagement_id) as conn:
            state = get_engagement(conn, engagement_id)
        return state is not None and state.accepts_work

    # -- 3. live_tasks ------------------------------------------------------------------------

    def live_tasks(self, engagement_id: str) -> tuple[LiveTask, ...]:
        with engagement_scope(engagement_id) as conn:
            state = query_state(
                conn, engagement_id=engagement_id, task_status=LIVE_STATUSES,
                task_limit=self._live_task_limit + 1, decision_limit=0)
        rows = state["tasks"]
        if len(rows) > self._live_task_limit:
            raise LiveTasksNotReadable(
                f"more than {self._live_task_limit} live tasks in {engagement_id}")
        return tuple(LiveTask(task_id=row["task_id"], status=row["status"]) for row in rows)

    # -- 4. take_snapshot ---------------------------------------------------------------------

    def take_snapshot(self, engagement_id: str) -> LoopSnapshot:
        with engagement_scope(engagement_id) as conn:
            round_snapshot = take_round_snapshot(conn, limit=self._window_limit)
            candidates = candidates_from_registry(conn)
            if self._optional.names:                    # D69-TOOLS T1, plan item 269
                candidates = candidates_from_registry(conn, optional=self._optional.names,
                                                      web_ports=self._optional.web_ports)
            exact_targets = exact_targets_from_registry(conn)           # plan item 281
        return LoopSnapshot(engagement_id=engagement_id, round=round_snapshot,
                            candidates=candidates, exact_targets=exact_targets)

    # -- 5. plan ------------------------------------------------------------------------------

    def plan(self, engagement_id: str, snapshot: object) -> PlanResult:
        snap = self._own_snapshot(engagement_id, snapshot)
        state = build_state_summary(
            snap.round, engagement_id=engagement_id, objective=self._objective)
        if self._task_ledger:                           # D69-LEDGER, plan item 239
            system_fields = ledger_of(engagement_id)
            state = dataclasses.replace(state, tasks=system_fields.tasks,
                                        decisions=system_fields.decisions,
                                        request_paths=system_fields.request_paths)
        self._refusals.engagement_id = engagement_id
        began = len(self._refusals.facts())
        if self._optional.names:                        # D69-DISCLOSE, plan item 287
            state = dataclasses.replace(state, refusals=self._untold(engagement_id))
        before = self._calls_of(self._supervisor)
        outcome = plan_and_create_tasks(
            supervisor=self._supervisor, state=state, candidates=snap.candidates,
            engagement_id=engagement_id, created_by=self._supervisor.agent_id,
            ledger=self._ledger, counter=self._refusals)
        self._note_refused_replies(self._supervisor, before, SIDE_PLAN)
        if outcome.failure is None:
            self._told[engagement_id] = began
        whole = [r.reason for r in self._refusals.facts()[began:] if r.side == SIDE_PLAN]
        for created in outcome.created:
            self._tasks[created.task_id] = created.task
        return PlanResult(
            created=tuple(_planned(c.task_id, c.task) for c in outcome.created),
            failure=outcome.failure, exact_targets=len(snap.exact_targets),
            returned=outcome.returned, refusal_code=whole[-1] if whole else None)

    def _untold(self, engagement_id: str) -> tuple[RefusalRecord, ...]:
        """The engagement's refusals that no usable plan's prompt has held, counted by kind."""
        counted = Counter(
            (r.side, r.action, r.target_type, r.reason)
            for r in self._refusals.facts()[self._told.get(engagement_id, 0):]
            if r.engagement_id == engagement_id)
        return tuple(RefusalRecord(*kind, count=count) for kind, count in sorted(counted.items()))

    @staticmethod
    def _calls_of(role: object) -> int:
        calls = getattr(role, "calls", None)
        return len(calls) if isinstance(calls, list) else 0

    def _note_refused_replies(self, role: object, before: int, side: str) -> None:
        """Each call since ``before`` whose reply the role refused by its own rules."""
        for call in (getattr(role, "calls", None) or [])[before:]:
            code = getattr(call, "refusal_code", None)
            if code is not None:
                action, target_type = getattr(call, "refused", (None, None))
                self._refusals.record_reply(side=side, reason=code, action=action,
                                            target_type=target_type)

    # -- 6. claim -----------------------------------------------------------------------------

    def claim(self, engagement_id: str) -> str | None:
        with engagement_scope(engagement_id) as conn:
            return claim_task(conn, engagement_id=engagement_id, agent_id=self._worker.agent_id)

    # -- 7. work ------------------------------------------------------------------------------

    def work(self, engagement_id: str, task_id: str, snapshot: object) -> WorkResult:
        snap = self._own_snapshot(engagement_id, snapshot)
        task = self._tasks.get(task_id)
        if task is None:
            raise LookupError(f"task {task_id} was not planned by this adapter")
        self._refusals.engagement_id = engagement_id
        calls = getattr(self._worker, "calls", None)
        before = len(calls) if isinstance(calls, list) else None
        if isinstance(self._worker, BaseWorker):        # plan item 281: for its discovery only
            self._worker.exact_targets = snap.exact_targets
        try:
            proposal = self._worker.propose(
                task=task, candidates=snap.candidates,
                observations=snap.round.observations_for_task(), task_id=task_id)
        finally:
            if isinstance(self._worker, BaseWorker):
                self._worker.exact_targets = ()
        if before is not None:               # D69-NC-9 (plan item 196): the task on the call
            for index in range(before, len(calls)):
                if isinstance(calls[index], WorkerCall):
                    calls[index] = dataclasses.replace(calls[index], task_id=task_id)
            self._note_refused_replies(self._worker, before, SIDE_PROPOSAL)     # plan item 287
        if proposal is None:
            return WorkResult(refusal=True)
        if proposal.action == HTTP_FINGERPRINT:         # D69-TOOLS T3, plan item 279
            proposal = self._with_source(engagement_id, task_id, proposal)
        return WorkResult(proposal=proposal, action=proposal.action)

    def _with_source(self, engagement_id: str, task_id: str,
                     proposal: ProposedAction) -> ProposedAction:
        """``proposal`` with the evidence the harness found, and without one when there is none;
        never with what it carried. ``decide_after_work`` refuses the one without."""
        target = {key: value for key, value in proposal.target.items()
                  if key != SOURCE_EVIDENCE_KEY}
        self._sources.pop(task_id, None)
        found = source_of(engagement_id, target)
        if found is not None:
            target[SOURCE_EVIDENCE_KEY] = self._sources[task_id] = found
        return dataclasses.replace(proposal, target=target)

    # -- 8. load_policy -----------------------------------------------------------------------

    def load_policy(self, engagement_id: str) -> object:
        with engagement_scope(engagement_id) as conn:
            return load_effective_policy(conn, engagement_id)

    # -- 9. propose ---------------------------------------------------------------------------

    def propose(self, engagement_id: str, task_id: str, proposal: object, policy: object,
                idempotency_key: str) -> object:
        if not isinstance(proposal, ProposedAction):
            raise TypeError("a proposal is a ProposedAction")
        if proposal.task_id is not None and proposal.task_id != task_id:
            raise ValueError("the proposal names a task other than the one claimed")
        carried = dataclasses.replace(proposal, task_id=task_id)
        if proposal.action == DNS_RESOLVE:              # D69-TOOLS T1, plan item 269
            return self._propose_dns(engagement_id, carried, policy, idempotency_key)
        if proposal.action == WEB_GET:                  # D69-TOOLS T2, plan item 274
            return self._propose_web(engagement_id, carried, policy, idempotency_key)
        if proposal.action == HTTP_FINGERPRINT:         # D69-TOOLS T3, plan item 279
            return self._propose_fingerprint(engagement_id, carried, policy, idempotency_key)
        return propose_action(
            engagement_id=engagement_id, proposal=carried, reviewer=self._reviewer,
            policy=policy, agent_id=self._worker.agent_id, actor=self._actor,
            sandbox=self._sandbox, idempotency_key=idempotency_key)

    def _propose_dns(self, engagement_id: str, carried: ProposedAction, policy: object,
                     idempotency_key: str) -> object:
        """The registration's nameserver and network, never the proposal's, and dnsx's image."""
        if not self._optional.dns_resolve:
            raise ValueError("dns.resolve is not turned on for this run")
        target = {**carried.target, "dns_server": self._optional.dns_server}
        return propose_action(
            engagement_id=engagement_id, proposal=dataclasses.replace(carried, target=target),
            reviewer=self._reviewer, policy=policy, agent_id=self._worker.agent_id,
            actor=self._actor, sandbox=sandbox_for_action(carried.action, self._sandbox),
            network_allowlist=list(self._optional.dns_network_allowlist),
            idempotency_key=idempotency_key)

    def _propose_web(self, engagement_id: str, carried: ProposedAction, policy: object,
                     idempotency_key: str) -> object:
        """The registration's two networks for a proxy of the run's own; the port and the path are
        the proposal's, checked by ``decide_after_work`` before this is reached."""
        if not self._optional.web_get:
            raise ValueError("web.get is not turned on for this run")
        return propose_action(
            engagement_id=engagement_id, proposal=carried, reviewer=self._reviewer,
            policy=policy, agent_id=self._worker.agent_id, actor=self._actor,
            sandbox=sandbox_for_action(carried.action, self._sandbox),
            egress_proxy=RunProxy(tool_network=self._optional.web_tool_network,
                                  target_network=self._optional.web_target_network),
            idempotency_key=idempotency_key)

    def _propose_fingerprint(self, engagement_id: str, carried: ProposedAction, policy: object,
                             idempotency_key: str) -> object:
        """The evidence ``work`` found for this task, and whatweb's image. No proxy and no
        allowlist: dispatch gives the container no network."""
        if not self._optional.http_fingerprint:
            raise ValueError("http.fingerprint is not turned on for this run")
        source = self._sources.pop(carried.task_id, None)
        if source is None:
            raise ValueError("no evidence was found for this task's http.fingerprint")
        target = {**carried.target, SOURCE_EVIDENCE_KEY: source}
        return propose_action(
            engagement_id=engagement_id, proposal=dataclasses.replace(carried, target=target),
            reviewer=self._reviewer, policy=policy, agent_id=self._worker.agent_id,
            actor=self._actor, sandbox=sandbox_for_action(carried.action, self._sandbox),
            idempotency_key=idempotency_key)

    # -- 10. complete -------------------------------------------------------------------------

    def complete(self, engagement_id: str, task_id: str, summary: str) -> None:
        with engagement_scope(engagement_id) as conn:
            complete_task(conn, engagement_id=engagement_id, task_id=task_id,
                          result_summary=summary, actor=self._actor)

    # -- helpers ------------------------------------------------------------------------------

    @staticmethod
    def _own_snapshot(engagement_id: str, snapshot: object) -> LoopSnapshot:
        if not isinstance(snapshot, LoopSnapshot) or snapshot.engagement_id != engagement_id:
            raise TypeError("the snapshot is not this adapter's snapshot of this engagement")
        return snapshot


def _planned(task_id: str, task: ProposedTask) -> PlannedTask:
    """A created task as the loop gets it: its id, and for the run's record (D69-OBS, plan item
    233) its action, its target and the target's path apart (plan item 281; ``None`` if the
    canonicalizer refuses it, which the task source has already ruled out) and its scope object."""
    target, path = split_target(task.target)
    return PlannedTask(task_id=task_id, action=task.action, target=target,
                       scope_object_id=task.scope_object_id, path=path)
