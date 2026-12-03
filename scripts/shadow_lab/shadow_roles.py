"""The laboratory shadow's roles (D69-NC-9, plan items 195-197): the three real headless roles and
the Docker sandbox.

Item 195 (a) authorizes the laboratory shadow with real models. This factory returns, each with its
default arguments (``headless.DEFAULT_MODEL``, the real ``subprocess.run``):

* **Supervisor**: :class:`~agents.llm.claude_code_headless_supervisor.ClaudeCodeHeadlessSupervisor`;
* **Worker**: :class:`~agents.llm.claude_code_headless_worker.ClaudeCodeHeadlessWorker`;
* **Reviewer**: :class:`~agents.llm.claude_code_headless_reviewer.ClaudeCodeHeadlessReviewer`
  (item 195 (b));
* **Sandbox**: :class:`~tool_gateway.sandbox.DockerSandbox`, as S8's dry run used it.

Every call of the three reads the ``apiKeySource`` the CLI reports and is refused unless it is
``"none"`` (D69-NC-6, plan items 182-184). The factory ``build`` may be called once: a second call
raises. ``run_shadow`` accepts its string only under a shadow registration
(``REGISTERED_SHADOW``), and ``run_harness`` only when ``run_shadow`` hands it in with the roles it
built; it is in no approved list. No model is called here: building a role calls nothing.
"""

from __future__ import annotations

from dataclasses import dataclass

from agents.llm.claude_code_headless_reviewer import ClaudeCodeHeadlessReviewer
from agents.llm.claude_code_headless_supervisor import ClaudeCodeHeadlessSupervisor
from agents.llm.claude_code_headless_worker import ClaudeCodeHeadlessWorker
from tool_gateway.sandbox import DockerSandbox

#: The factory string a shadow registration names (``REGISTERED_SHADOW_FACTORY``).
FACTORY = "scripts.shadow_lab.shadow_roles:build"


@dataclass
class Roles:
    supervisor: object
    worker: object
    reviewer: object
    sandbox: object


#: Every ``Roles`` that ``build`` made; a second call raises.
BUILT: list[Roles] = []


def build() -> Roles:
    """The laboratory shadow's roles, from a factory that may be called once."""
    if BUILT:
        raise RuntimeError("the shadow role factory was called a second time")
    BUILT.append(Roles(ClaudeCodeHeadlessSupervisor(), ClaudeCodeHeadlessWorker(),
                       ClaudeCodeHeadlessReviewer(), DockerSandbox()))
    return BUILT[-1]
