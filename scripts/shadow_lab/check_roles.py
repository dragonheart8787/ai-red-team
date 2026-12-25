"""The roles of a registration's check (plan item 294): ``shadow_roles``' three classes and
sandbox, with one thing else: what runs the CLI is :func:`scripted`, so NO MODEL IS CALLED.

    scripts.shadow_lab.check_roles:build      (``check_registration`` puts it in a clone's place of
                                               the registered factory; no registration has it)

Everything above the subprocess is the real roles': the prompts, the schemas, the command line, the
reading of the reply, the checks. The scripted CLI answers in the stream's form. It plans each of
the shadow's four tools once, in two rounds, and then nothing, so that the run ends by itself; the
Worker proposes the task it is given; the Reviewer says ``low``. The tools are real and run in the
laboratory. What it says of itself (no API key, a served model) is this file's, not a service's.
"""

from __future__ import annotations

import json
import subprocess

from agents.llm.claude_code_headless_reviewer import ClaudeCodeHeadlessReviewer
from agents.llm.claude_code_headless_supervisor import ClaudeCodeHeadlessSupervisor
from agents.llm.claude_code_headless_worker import ClaudeCodeHeadlessWorker
from scripts.shadow_lab.setup_shadow6 import IP, NAME
from scripts.shadow_lab.shadow5_reading import SERVED_MODELS
from scripts.shadow_lab.shadow_roles import Roles
from tool_gateway.sandbox import DockerSandbox

FACTORY = "scripts.shadow_lab.check_roles:build"
#: What is planned in each round: (action, target type, target). After the last, nothing.
PLANS = ((("dns.resolve", "fqdn", NAME), ("network.scan", "ip", IP), ("web.get", "ip", IP)),
         (("http.fingerprint", "ip", IP),))
#: What a proposal has beside its target.
MORE = {"network.scan": {"scan_type": "connect", "ports": "8080"},
        "web.get": {"port": 8080, "path": "/"}, "http.fingerprint": {"port": 8080, "path": "/"}}


def _header(prompt: str) -> dict:
    """The JSON object the harness's own half of a prompt begins with."""
    return json.JSONDecoder().raw_decode(prompt, prompt.index("{"))[0]


def _scope_for(header: dict, action: str) -> str:
    return next(c["scope_object_id"] for c in header["authorized_scope_objects"]
                if action in c["allowed_actions"])


def _answer(payload: dict, command: list[str]) -> subprocess.CompletedProcess:
    events = ({"type": "system", "subtype": "init", "apiKeySource": "none"},
              {"type": "result", "subtype": "success", "is_error": False, "num_turns": 1,
               "result": json.dumps(payload), "usage": {"input_tokens": 1, "output_tokens": 1},
               "modelUsage": {SERVED_MODELS[0]: {}}})
    return subprocess.CompletedProcess(command, 0, "\n".join(map(json.dumps, events)) + "\n", "")


def _prompt_of(command: list[str]) -> str:
    return command[command.index("--print") + 1]


def scripted_supervisor():
    left = [*PLANS]

    def run(command, **_):
        header = _header(_prompt_of(command))
        tasks = [{"scope_object_id": _scope_for(header, action), "action": action,
                  "target_type": kind, "target_value": value, "goal": "scripted", "priority": 1}
                 for action, kind, value in (left.pop(0) if left else ())]
        return _answer({"status_assessment": "work_remains" if tasks else "objective_met",
                        "assessment_note": "scripted", "tasks": tasks}, command)
    return run


def scripted_worker(command, **_):
    header = _header(_prompt_of(command))
    action, identity = header["task"]["action"], header["task"]["target"]["logical_identity"]
    return _answer({"scope_object_id": _scope_for(header, action), "action": action,
                    "target_type": identity["type"], "target_value": identity["value"],
                    "reason": "scripted", "writes_data": False, "changes_state": False,
                    **MORE.get(action, {})}, command)


def scripted_reviewer(command, **_):
    return _answer({"risk_hint": "low"}, command)


#: Every ``Roles`` that ``build`` made; a second call raises.
BUILT: list[Roles] = []


def build() -> Roles:
    """The check's roles, from a factory that may be called once."""
    if BUILT:
        raise RuntimeError("the check's role factory was called a second time")
    BUILT.append(Roles(ClaudeCodeHeadlessSupervisor(runner=scripted_supervisor()),
                       ClaudeCodeHeadlessWorker(runner=scripted_worker),
                       ClaudeCodeHeadlessReviewer(runner=scripted_reviewer), DockerSandbox()))
    return BUILT[-1]
