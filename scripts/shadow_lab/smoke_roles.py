"""The smoke test's roles (D69-NC-6, plan items 182-184): the real Worker, scripted others.

The smoke test of plan item 169 (d) calls the real Worker a few times on the subscription and
dispatches no scan. This factory returns:

* **Worker**: :class:`~agents.llm.claude_code_headless_worker.ClaudeCodeHeadlessWorker` with its
  defaults (``headless.DEFAULT_MODEL``, the real ``subprocess.run``). Its every call reads the
  ``apiKeySource`` the CLI reports and is refused unless it is ``"none"`` (plan item 182).
* **Supervisor**: plans one ``network.scan`` task a round, ``ip`` :data:`TARGET`, on the first
  scope candidate, made the way ``scripts/shadow_lab/dryrun_roles.py`` makes its tasks (the base's
  ``_to_tasks``). A task has no ports field (``ProposedTask``), so port :data:`PORTS` is named in
  its goal; which ports to propose is the Worker's.
* **Reviewer**: ``low``, as the dry run's.
* **Sandbox**: :class:`SmokeRefusingSandbox`, which raises ``NotStarted`` before anything: an
  allowed dispatch is recorded as failed and refused (``tool_run.refused``), no container starts.

The factory ``build`` may be called once: a second call raises. ``run_shadow`` accepts its string
only under a smoke registration (``REGISTERED_SMOKE``), and ``run_harness`` only when
``run_shadow`` hands it in with the roles it built; it is in no approved list. No model is called
here; the Worker calls one only when the loop asks it.
"""

from __future__ import annotations

import time
from dataclasses import dataclass

from agents.llm.claude_code_headless_worker import ClaudeCodeHeadlessWorker
from agents.llm.reviewer_base import BaseReviewer, ReviewCall
from agents.llm.supervisor_base import BaseSupervisor, SupervisorCall, SupervisorRefusal
from tool_gateway.sandbox import NotStarted

#: The factory string a smoke registration names (``REGISTERED_SMOKE_FACTORY``).
FACTORY = "scripts.shadow_lab.smoke_roles:build"
ACTION = "network.scan"
TARGET = "10.82.0.10"
PORTS = "2222"


@dataclass
class Roles:
    supervisor: object
    worker: object
    reviewer: object
    sandbox: object


class SmokeSupervisor(BaseSupervisor):
    agent_id = "nc6-smoke-supervisor"
    model = "scripted-supervisor"

    def plan(self, *, state, candidates):
        started = time.monotonic()
        if not candidates:
            return self._refuse(started, "no scope candidates were offered")
        payload = {"status_assessment": "work_remains", "assessment_note": "scripted",
                   "tasks": [{"scope_object_id": candidates[0].scope_object_id, "action": ACTION,
                              "target_type": "ip", "target_value": TARGET,
                              "goal": f"scan port {PORTS} of {TARGET}", "priority": 1}]}
        try:
            tasks = self._to_tasks(payload, candidates=candidates)
        except SupervisorRefusal as exc:
            return self._refuse(started, f"unusable plan: {exc}")
        self.calls.append(SupervisorCall(
            latency_seconds=time.monotonic() - started, input_tokens=0, output_tokens=0,
            model=self.model, task_count=len(tasks), status_assessment="work_remains",
            assessment_note="scripted"))
        return tasks


class SmokeReviewer(BaseReviewer):
    reviewer_id = "nc6-smoke-reviewer"
    model = "scripted-reviewer"

    def review(self, *, proposal, canonical_target):
        started = time.monotonic()
        opinion = self._to_opinion({"risk_hint": "low"})
        self.calls.append(ReviewCall(latency_seconds=time.monotonic() - started,
                                     input_tokens=0, output_tokens=0, model=self.model))
        return opinion


class SmokeRefusingSandbox:
    """A sandbox that starts nothing: ``run`` raises ``NotStarted`` before any Docker call, so the
    dispatch is recorded as failed and refused, with no run output and no evidence."""

    def run(self, **kwargs):
        raise NotStarted("the smoke test starts no container (D69-NC-6)")


#: Every ``Roles`` that ``build`` made; a second call raises.
BUILT: list[Roles] = []


def build() -> Roles:
    """The smoke test's roles, from a factory that may be called once."""
    if BUILT:
        raise RuntimeError("the smoke role factory was called a second time")
    BUILT.append(Roles(SmokeSupervisor(), ClaudeCodeHeadlessWorker(), SmokeReviewer(),
                       SmokeRefusingSandbox()))
    return BUILT[-1]
