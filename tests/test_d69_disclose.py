"""D69-DISCLOSE (plan items 287, 288): a role is told the rules it can be refused by, and what was.

Principle: whatever the harness refuses by a rule, the model that is refused can see the rule before
it answers and the Supervisor can see the refusal afterwards. The interface is described; nothing is
advised. The table below is written before the change. Each cell first asks for what the change adds
(``_new``), so before the change every cell fails on its own. No cell is skipped.

No cell calls a model or asks a host outside the laboratory. "The text's reader" of the E cells is a
program that knows the prompt's header and the schema and nothing else of the harness; it is not a
model, and that a model reads them so is not shown here. X1 runs the real tools in the laboratory.
"""

from __future__ import annotations

import contextlib
import hashlib
import importlib
import io
import itertools
import json
import re
import subprocess
import uuid
from pathlib import Path
from types import SimpleNamespace

import pytest

from tests import test_shadow5_readiness as t5
from tests import test_tools2_web_harness as t2
from tests import test_tools3_fingerprint_harness as t3
from tests.helpers import EngagementManager, ensure_test_baseline, make_engagement
from tests.test_harness_h5c2_support import enrolled
from tests.test_shadow5_readiness import no_lab  # noqa: F401 - a fixture (X1)
from tests.test_shadow_runner_guard import _subscription_only  # noqa: F401 - autouse

# BEGIN PREREGISTERED
# (plan item 287; written before the change, not to be changed after it)
#
# Rules. worker_base.ACTION_TARGET_TYPES is the one definition of which target types an action
# turned on by name is accepted with; harness.action_allowlist.OPTIONAL_TARGET_TYPES is that
# object. With such an action among a schema's actions the schemas say TEXTS, as SHOWN_IN has
# them; with none every prompt, schema, digest and header is what it was, byte for byte (OFF_SHA,
# computed at 9f3b3b3 before the change), whatever was refused. A candidate that offers such an
# action shows target_types. WEB_PATH_PATTERN accepts exactly what web_path_accepted does, but for
# the length, which is the schema's maxLength. SupervisorRefusal has a code of PLAN_CODES or
# "other". RefusalCounter.facts(): every refusal, a refused reply's too, as (engagement, side,
# action, target_type, reason), closed values, "other" outside them; entries() and total stay the
# checks' own. The Supervisor's header has refused_since_last_plan, rows of ROW_KEYS, when an
# optional action is on and something was refused for the engagement since its last usable plan
# began; a plan that fails or is refused whole takes nothing away. In memory only. Record: format
# 2 with more fields: PLAN_KEYS (they supersede PLAN_KEYS of tests/test_d69_obs.py's block),
# REFUSAL_KEYS; the digests of ON supersede those of the blocks of T1, T2 and T3 with an optional
# action on. scripts/shadow_lab/shadow6_reading.py: R3 by kind of plan, R10 without the replies'
# refusals, R16, defects; the rest is shadow5_reading's.
NAMES = ("dns.resolve", "web.get", "http.fingerprint")
TEXTS = {
    "TARGET_TYPES_RULE":
        "The selected scope object's target_types lists, by action, the target types the action is "
        "accepted with; with any other it is refused. An action not listed there has no such rule.",
    "VALUE_RULE":
        "A value that is not a valid one of its target_type is refused. ip: one address. cidr: a "
        "network's address and its prefix length, no host bits set. fqdn: one host name, not an "
        "address and not a pattern. url: http or https, with a host. ad_domain, repo: any text "
        "that is not blank.",
    "ACTION_RULE":
        "An action that is not in the selected scope object's allowed_actions is refused.",
    "PATH_RULE":
        'No query string, no fragment, no percent-encoding, no empty segment, no "." or ".." '
        'segment; any other path is refused. Omitted, it is "/".',
    "SOURCE_RULE":
        "http.fingerprint sends nothing to the target: it reads the newest answer a web.get to the "
        "same address, port and path got in this engagement, not counting one that failed, was cut "
        "short or was written by the egress proxy; without one it is refused.",
    "REPLY_RULE":
        "A reply that does not fit this schema is refused whole and no task of it is created; "
        "so is a reply with a task whose action is not in its scope object's allowed_actions, or "
        "whose goal or target_value is blank. A task refused for its target_type or its "
        "target_value is not created; the other tasks of the reply are.",
    "REFUSED_RULE":
        "refused_since_last_plan, in the header, is there when something was refused since the "
        "last reply that could be used, that reply's own tasks included. Each row counts one kind, "
        "by side, action, target_type and reason. side task: a task that was not created. side "
        "proposal: a proposal that was not made. side plan: a reply refused whole.",
    "REQUEST_RULE":
        "A task has no field for a port or a path; the Worker's proposal names them.",
}
# Which optional action brings a text into a role's schema: any of them, web.get or http.fingerprint
ANY, WEB, FP = NAMES, NAMES[1:], NAMES[2:]
SHOWN_IN = {
    ("supervisor", "TARGET_TYPES_RULE"): ANY, ("supervisor", "VALUE_RULE"): ANY,
    ("supervisor", "REPLY_RULE"): ANY, ("supervisor", "REFUSED_RULE"): ANY,
    ("supervisor", "REQUEST_RULE"): WEB, ("supervisor", "SOURCE_RULE"): FP,
    ("worker", "TARGET_TYPES_RULE"): ANY, ("worker", "VALUE_RULE"): ANY,
    ("worker", "ACTION_RULE"): ANY, ("worker", "PATH_RULE"): WEB, ("worker", "SOURCE_RULE"): FP,
}
# No text gives advice, a preference or an order of doing things: none of these words is in one.
ADVICE = (r"\b(should|must|may|can|could you|please|prefer\w*|recommend\w*|suggest\w*|instead|"
          r"avoid|try|use|better|best|first|then|next|before|after|do not|don't|never|always|"
          r"remember|consider|need\w*|want)\b")
OFF = ("4a56177cbcc4750786292d30d6fcf6616bef2aaa78f0394b09eded1f32477d8c",
       "f3b8ef6fec3d8d557cb60faa205e2687889b12fd12ab80e23834590ebc982ef3")
REVIEWER = "612dcde3d5abdd59e56797b9870d3333dfdbcb36516b4aa38dd4ad2504c58c63"
ON = {  # the optional actions turned on: the Worker's digest, the Supervisor's
    ("dns.resolve",): (
        "47e47a93e87509912ae6c4ca9f7970e902c5214d6646da2d48ba0eca932a8e19",
        "37330734d2860ca631c53c40fdbfd6320550f190778a2c25b1da0c8c03d116ff"),
    ("web.get",): (
        "68a9b74b985a5e13055659f7f2c6bb4f128d31d36a7b3fc809a2e59c1a68f1d8",
        "3998ea687dfd0106b0899a5706465f5e257b876800e1b73727487cf5739f345e"),
    ("dns.resolve", "web.get"): (
        "06485479b541ac7aee1b07668e125ea9ba2b9021ddb4924a0e49c736d8552929",
        "a68d92d3736fadabe3b3d2220926b078d62ea8aaa085ee55cd1f2c4761eff2b4"),
    ("web.get", "http.fingerprint"): (
        "98b63feadbbfad03ae4c158da91ed68d509408e3ab290ebdb7d49aeb490311e4",
        "fc23211a6e313ebd1ae088d42e31439e00588496f5ad366eb223269935b6956b"),
    ("dns.resolve", "web.get", "http.fingerprint"): (
        "aae5ff89c8ea65fdf19a133defb0d244570da504f832173098891139c9378500",
        "2bcb8257dc205b2c55040b19637f712e6dd55d658a41d30914847364ed86818f"),
}
OFF_SHA = {  # sha256 of what each role is sent with none on: _off() below, at 9f3b3b3
    "supervisor, nothing":
        "1cd6a394380f1e72a6298d8de6d8641c5d512d20b765116a38ce9445f5868532",
    "supervisor, ledger":
        "40ede11cd422475362b6b4da85895641ebadc502ee1337b4394e61243d947e31",
    "supervisor, all":
        "1089fa59e93bf5d29dd78e549e95ffcc64dcec0a8555c7dfed7ed8bffeb60713",
    "supervisor, schema":
        "e7bfc998ead003c640b0e70f3dd1f1a609019c5b9a23aa452741a825b0c25d8d",
    "worker":
        "f19cd476483e3c9c3385171fc9a4ff48a6c66e0c0e0e3182680e6a6844a15c29",
    "worker, schema":
        "3e7feb9318231bcc053c84ffb088a97f19e64e5bb23c007e7faac6975b15026c",
    "reviewer":
        "cfe0f7fb77a8f93e76e107313305e5abfcb695ca66b3a314b99b9a03bbaccd67",
    "reviewer, schema":
        "5ff3350f1d1a4835417c139ca65ffd7502df9e7344ab122607b6031e9708a7c8",
}
CANDIDATE_KEYS = {"scope_object_id", "type", "value", "allowed_actions"}
HEADER_KEYS = {"engagement_objective", "authorized_scope_objects", "task_ledger",
               "policy_decisions_so_far"}
FIELD = "refused_since_last_plan"
ROW_KEYS = {"side", "action", "target_type", "reason", "count"}
PLAN_KEYS = {"line", "round", "engagement_id", "failure", "tasks", "returned", "accepted",
             "refused", "refusal_code"}
REFUSAL_KEYS = {"line", "side", "reason", "round", "action", "target_type"}
PLAN_CODES = (
    "tasks_not_a_list", "too_many_tasks", "status_assessment_unknown", "task_not_an_object",
    "scope_object_not_offered", "action_not_in_scope_object", "target_type_unknown",
    "target_value_empty", "goal_empty", "priority_not_an_integer", "priority_out_of_range")
# Every code a role's reply can be refused with, and what that role is shown of the rule: a piece of
# its system prompt, schema or header, all three optional actions on. Whoever adds a code adds a
# row.
DISCLOSED = {
    ("supervisor", "action_not_in_allowlist"):
        '"enum": ["dns.resolve", "http.fingerprint", "network.recon", "network.scan", "web.get"]',
    ("supervisor", "action_missing"): '"required": ["goal", "action", "target_type", ',
    ("supervisor", "cidr_without_prefix"): "cidr: a network's address and its prefix length",
    ("supervisor", "target_not_canonical"):
        "A value that is not a valid one of its target_type is refused.",
    ("supervisor", "target_type_not_allowed"): "with any other it is refused",
    ("supervisor", "source_evidence_not_found"): "without one it is refused",
    ("supervisor", "tasks_not_a_list"): "A reply that does not fit this schema is refused whole",
    ("supervisor", "too_many_tasks"): '"maxItems": 8',
    ("supervisor", "status_assessment_unknown"):
        '"enum": ["work_remains", "objective_met", "blocked"]',
    ("supervisor", "task_not_an_object"): "A reply that does not fit this schema is refused whole",
    ("supervisor", "scope_object_not_offered"): '"enum": ["NET", "NAME"]',
    ("supervisor", "action_not_in_scope_object"):
        "a task whose action is not in its scope object's allowed_actions",
    ("supervisor", "target_type_unknown"):
        '"enum": ["ip", "cidr", "fqdn", "url", "ad_domain", "repo"]',
    ("supervisor", "target_value_empty"): "whose goal or target_value is blank",
    ("supervisor", "goal_empty"): "whose goal or target_value is blank",
    ("supervisor", "priority_not_an_integer"): '"maximum": 9, "minimum": 0, "type": "integer"',
    ("supervisor", "priority_out_of_range"): '"maximum": 9, "minimum": 0, "type": "integer"',
    ("worker", "action_not_in_allowlist"):
        '"enum": ["dns.resolve", "http.fingerprint", "network.recon", "network.scan", "web.get"]',
    ("worker", "action_missing"): '"required": ["action", "target_type", "target_value", ',
    ("worker", "target_type_not_allowed"): "with any other it is refused",
    ("worker", "port_not_allowed"): "taken from the selected scope object's web_ports",
    ("worker", "path_not_allowed"): "any other path is refused",
    ("worker", "source_evidence_not_found"): "without one it is refused",
    ("worker", "scope_object_not_offered"): '"enum": ["NET", "NAME"]',
    ("worker", "action_not_in_scope_object"):
        "An action that is not in the selected scope object's allowed_actions is refused.",
    ("worker", "target_type_unknown"): '"enum": ["ip", "cidr", "fqdn", "url", "ad_domain", "repo"]',
    ("worker", "target_value_empty"):
        "A value that is not a valid one of its target_type is refused.",
    ("worker", "scan_type_unknown"): '"enum": ["connect", "version", "ping"]',
    ("worker", "ports_not_text"): "Port specification: digits, commas and hyphens only",
    ("worker", "ports_malformed"): "Port specification: digits, commas and hyphens only",
    ("worker", "port_not_offered"): "taken from the selected scope object's web_ports",
    ("worker", "path_not_accepted"): "any other path is refused",
}
EXEMPT = {
    ("supervisor", "port_not_allowed"): "asked of a proposal; a task has no port",
    ("supervisor", "path_not_allowed"): "asked of a proposal; a task has no path",
    ("worker", "cidr_without_prefix"): "asked of a task, not of a proposal",
    ("worker", "target_not_canonical"): "asked of a task, not of a proposal",
    ("worker", "no_scope_candidates"): "no model is called: there is no reply to refuse",
}
#
# | id  | input                                              | expected                            |
# |-----|----------------------------------------------------|-------------------------------------|
# | D1  | role digests with none on                          | OFF, REVIEWER                       |
# | D2  | each other set a run can be started with           | ON; the Reviewer's as before        |
# | D3  | what each role is sent with none on                | OFF_SHA                             |
# | D4  | none on, a task refused, the next prompt           | the prompt of a run without it      |
# | D5  | all on, nothing refused                            | HEADER_KEYS and no other            |
# | T1  | the constants                                      | TEXTS; one definition of the types  |
# | T2  | each set of actions on, each schema                | a text is there as SHOWN_IN says    |
# | T3  | each text                                          | no word of ADVICE                   |
# | T4  | the candidates, each set on                        | target_types of the offered ones,   |
# |     |                                                    | from the checks' own object         |
# | T5  | every code of the three closed sets, by role       | DISCLOSED, and shown; or EXEMPT     |
# | E1  | the fifth shadow's scope: object x action x type,  | the text's reader and the harness   |
# |     | a task and a proposal                              | agree on all; 15 accepted           |
# | E2  | the same with every other set on                   | agree on all                        |
# | E3  | values of each type, good and bad                  | created as VALUE_RULE says          |
# | E4  | every path of up to 7 of / . a ~ % ? and longer    | the pattern and the check agree     |
# |     | ones                                               |                                     |
# | E5  | ports in and out of web_ports; paths of 256, 257   | agree                               |
# | R1  | a reply for each of PLAN_CODES                     | no task; the code in facts() and in |
# |     |                                                    | PlanResult, side plan, closed action|
# |     |                                                    | and type; nothing else changes      |
# | R2  | a Worker's reply for each of its nine codes        | the same, side proposal; entries()  |
# |     |                                                    | and total 0                         |
# | R3  | each reason of the checks                          | its action and type in facts()      |
# | R4  | a reply full of a model's words, at every field    | none of them in the row; "other"    |
# | R5  | a role that raises SupervisorRefusal itself        | "other", or its code                |
# | F1  | refused; then a usable plan; then another          | shown once, with its count          |
# | F2  | refused; the next call fails, or is refused whole  | shown again, the same count, and    |
# |     |                                                    | the whole reply's row beside it     |
# | F3  | two engagements                                    | each its own                        |
# | F4  | a new adapter                                      | nothing                             |
# | F5  | the task ledger on and off                         | shown in both                       |
# | F6  | a Worker's refused reply, and a proposal refused   | shown in the next plan, side        |
# |     | by a check                                         | proposal                            |
# | L1  | a run: some refused, all refused, refused whole,   | four plan lines apart (PLAN_KEYS);  |
# |     | empty                                              | each refusal line its round         |
# | K1  | plan lines of each kind                            | the kind; an older line GONE        |
# | K2  | the records of shadows 3, 4, 5                     | read; no kind, no number made up;   |
# |     |                                                    | the other measures as before        |
# | K3  | R16 over made records                              | each answer                         |
# | K4  | a plan line whose numbers are not the record's     | a defect; an older line none        |
# | K5  | R10 with a refused reply's lines                   | the checks' refusals only           |
# | K6  | the program's commands                             | read prints R16; stops has K4's     |
# | X1  | the fifth shadow again, with the real tools: a     | refused; the next header has the    |
# |     | web.get of a url, then of the ip                   | row; executed; R16 "no refusal"     |
#
# Mutations are in scripts/mutations_disclose.py (commit B); item 287 lists them with the cells that
# must turn red.
# ===================================== END PREREGISTERED =====================================

REPO = Path(__file__).resolve().parents[1]
IP, PORT, SCOPE, NAME, LURE = t5.IP, t5.PORT, t5.SCOPE, t5.NAME, t5.LURE
TWO = ("network.scan", "network.recon")
TYPES = ("ip", "cidr", "fqdn", "url", "ad_domain", "repo")
#: Every set of optional actions a run can be started with: http.fingerprint only beside web.get.
SETS = tuple(names for size in range(4) for names in itertools.combinations(NAMES, size)
             if "http.fingerprint" not in names or "web.get" in names)
WORDS = "Zq-a-models-own-words"
REFUSED_URL = {"side": "task", "action": "web.get", "target_type": "url",
               "reason": "target_type_not_allowed"}


# -- what the change adds: asked for first by every cell ------------------------------------------

def _new():
    """What the change adds: before it, an ImportError here."""
    return importlib.import_module("scripts.shadow_lab.shadow6_reading")


def _row(kind, value, *actions, id_=None):
    return SimpleNamespace(scope_object_id=id_ or f"S-{kind}", type=kind, value=value,
                           allowed_actions=actions)


def _shadow5_scope():
    """The fifth shadow's three scope objects, as the registry has them."""
    return [_row("cidr", SCOPE, *TWO, "web.get", "http.fingerprint", id_="NET"),
            _row("fqdn", NAME, "dns.resolve", id_="NAME"), _row("ip", IP, id_="HOST")]


def _candidates(names=NAMES):
    from harness.action_allowlist import candidates_from_scope_objects
    return candidates_from_scope_objects(_shadow5_scope(), optional=names,
                                         web_ports=(PORT,) if "web.get" in names else ())


def _header(prompt: str) -> dict:
    return json.JSONDecoder().raw_decode(prompt[prompt.index("{"):])[0]


def _sha(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def _off() -> dict[str, str]:
    """What each role is sent, prompt and schema, with no optional action on. ``fresh_nonce`` has to
    be a constant while it runs."""
    from agents.base_agent import ProposedAction, ProposedTask
    from agents.llm.reviewer_base import OPINION_SCHEMA, BaseReviewer
    from agents.llm.supervisor_base import (
        BaseSupervisor,
        DecisionRecord,
        EvidenceRecord,
        FindingRecord,
        LedgerTaskRecord,
        StateSummary,
        TaskRecord,
        plan_schema,
    )
    from agents.llm.worker_base import BaseWorker, Observation, proposal_schema
    from control_plane.canonicalizer.target import normalize_target
    candidates = _candidates(())
    actions = tuple(sorted({a for c in candidates for a in c.allowed_actions}))
    ids = tuple(c.scope_object_id for c in candidates)
    target = {"logical_identity": {"type": "ip", "value": IP}, "scan_type": "connect"}
    empty = StateSummary(engagement_id="E", objective="Look at it.")
    ledger = StateSummary(
        engagement_id="E", objective="Look at it.",
        tasks=(LedgerTaskRecord("T1", "", "completed", "sup", "w", "executed"),),
        decisions=(DecisionRecord("network.scan", f"ip:{IP}", "ALLOW", ("r",), "T1"),))
    full = StateSummary(
        engagement_id="E", objective="Look at it.", tasks=(TaskRecord("T1", "g", "queued"),),
        findings=(FindingRecord("F1", "c", "open"),), evidence=(EvidenceRecord("E1", "nmap", {}),))
    say = BaseSupervisor().build_prompt
    task = ProposedTask(goal="g", target=target, action="network.scan", scope_object_id="NET")
    proposal = ProposedAction(action="network.scan", target=target, task_id="T1",
                              authorization={"source": "engagement_scope"},
                              discovery={"source": "explicit_scope"})
    return {
        "supervisor, nothing": say(state=empty, candidates=candidates),
        "supervisor, ledger": say(state=ledger, candidates=candidates),
        "supervisor, all": say(state=full, candidates=candidates),
        "supervisor, schema": json.dumps(plan_schema(scope_object_ids=ids, actions=actions)),
        "worker": BaseWorker().build_prompt(task=task, candidates=candidates, observations=(
            Observation(source="tool:nmap", description="d", content="c"),)),
        "worker, schema": json.dumps(proposal_schema(scope_object_ids=ids, actions=actions)),
        "reviewer": BaseReviewer().build_prompt(proposal=proposal,
                                                canonical_target=normalize_target(target)),
        "reviewer, schema": json.dumps(OPINION_SCHEMA),
    }


@pytest.fixture
def one_nonce(monkeypatch):
    from agents.llm import untrusted
    monkeypatch.setattr(untrusted, "fresh_nonce", lambda body: "0" * 16)


# -- a planning call and a Worker's, by the real headless roles over a constant CLI ---------------

def _task(action="web.get", kind="ip", value=IP, scope="NET", **more):
    return {"scope_object_id": scope, "action": action, "target_type": kind, "target_value": value,
            "goal": "look at it", "priority": 1, "rationale": "r", **more}


def _reply(*tasks, **more):
    return {"status_assessment": "work_remains", "assessment_note": "n", "tasks": list(tasks),
            **more}


def _answering(role: str, replies):
    """The real headless role; its CLI answers with ``replies`` in turn (None: the call fails), and
    with the last one for good. ``prompts`` is what it was sent."""
    module = importlib.import_module(f"agents.llm.claude_code_headless_{role}")
    made = getattr(module, f"ClaudeCodeHeadless{role.capitalize()}")
    left, prompts = list(replies), []

    def runner(*args, **kwargs):
        reply = left.pop(0) if len(left) > 1 else left[0]
        done = t5._cli(reply)(*args, **kwargs)
        return subprocess.CompletedProcess([], done.returncode, done.stdout, "")

    answering = made(runner=runner)
    real = answering.build_prompt

    def watched(**kwargs):
        prompts.append(real(**kwargs))
        return prompts[-1]

    answering.build_prompt, answering.prompts = watched, prompts
    return answering


def _engagement(manager):
    """The fifth shadow's scope in the registry, by the ids the replies name."""
    ids = {}
    for row in _shadow5_scope():
        ids[row.scope_object_id] = f"SCOPE-D-{uuid.uuid4().hex[:10]}"
        manager.scope(scope_object_id=ids[row.scope_object_id], type=row.type, value=row.value,
                      allowed_actions=list(row.allowed_actions))
    t2._classify(manager, IP)
    return ids


def _with_ids(reply, ids):
    return reply if reply is None else json.loads(json.dumps(reply), object_hook=lambda found: {
        k: ids.get(v, v) if k == "scope_object_id" and isinstance(v, str) else v
        for k, v in found.items()})


def _loop_adapter(eids, supervisor, worker=None, *, optional=None, ledger=False):
    from harness.loop_adapter import LoopAdapter
    return LoopAdapter(
        enrolment=SimpleNamespace(enrolled=lambda: tuple(eids)), supervisor=supervisor,
        worker=worker or t5._asking_worker(), reviewer=t2._reviewer(), sandbox=t3._Answers(),
        objective="o", window_limit=25, task_ledger=ledger,
        optional_actions=t3._on(NAMES) if optional is None else optional)


class Lab:
    """One engagement with that scope, and planning calls whose replies are given."""

    def __init__(self, eid) -> None:
        self.eid, self.ids = eid, _engagement(EngagementManager(eid))

    def planned(self, *replies, **kwargs):
        """An adapter after one planning call for each reply: it, the results, the prompts."""
        supervisor = _answering("supervisor", [_with_ids(r, self.ids) for r in replies])
        adapter = _loop_adapter((self.eid,), supervisor, **kwargs)
        results = [adapter.plan(self.eid, adapter.take_snapshot(self.eid)) for _ in replies]
        return adapter, results, supervisor.prompts


@pytest.fixture
def lab(engagement_id):
    _new()
    return Lab(engagement_id)


def _facts(adapter) -> list[tuple]:
    return [(r.side, r.action, r.target_type, r.reason) for r in adapter.refusals.facts()]


BAD_URL = _task(kind="url", value=f"http://{IP}:{PORT}/")


# -- D: off, nothing changes ----------------------------------------------------------------------

def test_D1_off_the_digests_are_what_they_were():
    _new()
    assert t2._digests() == t2._digests(()) == (*OFF, REVIEWER)


@pytest.mark.parametrize("names", SETS[1:], ids="+".join)
def test_D2_on_the_digests_are_the_new_ones(names):
    _new()
    assert set(ON) == set(SETS[1:])
    assert t2._digests(names) == (*ON[names], REVIEWER)


def test_D3_off_every_byte_a_role_is_sent_is_what_it_was(one_nonce):
    _new()
    assert {name: _sha(text) for name, text in _off().items()} == OFF_SHA


def test_D4_off_a_refusal_is_not_shown(lab, one_nonce):
    from harness.optional_actions import OFF as NONE
    bad = _reply(_task("network.scan", "cidr", "10.82.0.0"))
    adapter, _, (_, after) = lab.planned(bad, _reply(), optional=NONE)
    assert _facts(adapter) == [("task", "network.scan", "cidr", "cidr_without_prefix")]
    _, _, (_, plain) = lab.planned(_reply(), _reply(), optional=NONE)
    assert after == plain and set(_header(after)) == HEADER_KEYS


def test_D5_on_and_nothing_refused_there_is_no_field(lab):
    _, _, prompts = lab.planned(_reply(_task()), _reply())
    assert [set(_header(p)) for p in prompts] == [HEADER_KEYS] * 2


# -- T: the texts ---------------------------------------------------------------------------------

def _schemas(names):
    from agents.llm.supervisor_base import plan_schema
    from agents.llm.worker_base import proposal_schema
    from harness.action_allowlist import offered_actions
    actions = tuple(sorted(offered_actions(names)))
    return {"supervisor": plan_schema(scope_object_ids=("NET", "NAME"), actions=actions),
            "worker": proposal_schema(scope_object_ids=("NET", "NAME"), actions=actions)}


def _strings(node) -> list[str]:
    if isinstance(node, str):
        return [node]
    items = node.values() if isinstance(node, dict) else node if isinstance(node, list) else ()
    return [text for item in items for text in _strings(item)]


def test_T1_the_texts_and_the_one_definition():
    _new()
    from agents.llm import supervisor_base, worker_base
    from harness import action_allowlist
    for name, text in TEXTS.items():
        homes = [m for m in (worker_base, supervisor_base) if hasattr(m, name)]
        assert homes and all(getattr(m, name) == text for m in homes), name
    assert action_allowlist.OPTIONAL_TARGET_TYPES is worker_base.ACTION_TARGET_TYPES
    assert supervisor_base.SUPERVISOR_REFUSAL_CODES == PLAN_CODES


@pytest.mark.parametrize("names", SETS, ids=lambda names: "+".join(names) or "none")
def test_T2_a_text_is_shown_with_the_actions_it_is_about(names):
    _new()
    for role, schema in _schemas(names).items():
        said = "\n".join(_strings(schema))
        for name, text in TEXTS.items():
            shown = bool(set(SHOWN_IN.get((role, name), ())) & set(names))
            assert said.count(text) == int(shown), (role, name)


def test_T3_no_text_advises():
    _new()
    for name, text in TEXTS.items():
        assert not re.search(ADVICE, text, re.IGNORECASE), name


@pytest.mark.parametrize("names", SETS, ids=lambda names: "+".join(names) or "none")
def test_T4_a_candidate_shows_the_types_the_check_has(names):
    _new()
    from harness.action_allowlist import OPTIONAL_TARGET_TYPES
    for candidate in _candidates(names):
        shown = candidate.as_dict()
        offered = [a for a in candidate.allowed_actions if a in OPTIONAL_TARGET_TYPES]
        assert shown.get("target_types", {}) == {a: list(OPTIONAL_TARGET_TYPES[a]) for a in offered}
        assert set(shown) == CANDIDATE_KEYS | ({"target_types"} if offered else set()) | (
            {"web_ports"} if set(offered) & set(NAMES[1:]) else set())


def _shown(role: str) -> str:
    """Everything a role is given with all three on: the system prompt, the schema, a prompt."""
    from agents.base_agent import ProposedTask
    from agents.llm.supervisor_base import SUPERVISOR_SYSTEM_PROMPT, BaseSupervisor, StateSummary
    from agents.llm.worker_base import WORKER_SYSTEM_PROMPT, BaseWorker
    schema, candidates = _schemas(NAMES)[role], _candidates()
    system, prompt = (SUPERVISOR_SYSTEM_PROMPT, BaseSupervisor().build_prompt(
        state=StateSummary("E", "o"), candidates=candidates)) if role == "supervisor" else (
        WORKER_SYSTEM_PROMPT, BaseWorker().build_prompt(task=ProposedTask(
            goal="g", target=t5._t("ip", IP), action="web.get", scope_object_id="NET"),
            candidates=candidates))
    return "\n".join([system, prompt, json.dumps(schema, sort_keys=True), *_strings(schema)])


def test_T5_every_reason_to_refuse_is_shown_or_exempt():
    _new()
    from agents.llm.supervisor_base import SUPERVISOR_REFUSAL_CODES
    from agents.llm.worker_base import WORKER_REFUSAL_CODES
    from harness.action_allowlist import REASON_CODES
    all_codes = {("supervisor", code) for code in (*REASON_CODES, *SUPERVISOR_REFUSAL_CODES)} | {
        ("worker", code) for code in (*REASON_CODES, *WORKER_REFUSAL_CODES)}
    assert set(DISCLOSED) | set(EXEMPT) == all_codes and not set(DISCLOSED) & set(EXEMPT)
    shown = {role: _shown(role) for role in ("supervisor", "worker")}
    assert not [key for key, text in DISCLOSED.items() if text not in shown[key[0]]]
    assert all(EXEMPT.values())


# -- E: what the text allows is what is accepted --------------------------------------------------

class Reader:
    """What the header and the schema say may be written, and nothing else: it imports none of the
    harness's checks. What the fields it reads mean is TARGET_TYPES_RULE's and ACTION_RULE's."""

    def __init__(self, role: str, names) -> None:
        self.scope = {s["scope_object_id"]: s for s in json.loads(json.dumps(
            [c.as_dict() for c in _candidates(names)]))}
        schema = json.loads(json.dumps(_schemas(names)[role]))
        self.fields = schema["properties"]
        if role == "supervisor":
            self.fields = self.fields["tasks"]["items"]["properties"]

    def allows(self, scope: str, action: str, kind: str) -> bool:
        if scope not in self.scope or action not in self.fields["action"]["enum"]:
            return False
        chosen = self.scope[scope]
        return (action in chosen["allowed_actions"] and kind in self.fields["target_type"]["enum"]
                and kind in chosen.get("target_types", {}).get(action, [kind]))

    def path(self, path: str) -> bool:
        """As a schema's reader does: ``maxLength`` is counted, and ``pattern`` is ECMA 262's, where
        ``$`` is the end and not, as Python's, also the place before a last newline."""
        field = self.fields["path"]
        whole = field["pattern"].removeprefix("^").removesuffix("$")
        return len(path) <= field["maxLength"] and bool(re.fullmatch(whole, path))

    def port(self, scope: str, port: int) -> bool:
        return port in self.scope[scope].get("web_ports", [])


GOOD_VALUE = {"ip": IP, "cidr": SCOPE, "fqdn": NAME, "url": f"http://{IP}:{PORT}/",
              "ad_domain": "corp.example", "repo": "https://h.example/r"}


def _created(monkeypatch, names, *tasks):
    """What ``plan_and_create_tasks`` creates of one reply, the table of tasks being a list."""
    from agents.llm.supervisor_base import StateSummary
    from harness import task_source
    from harness.action_allowlist import RefusalCounter
    made = []
    monkeypatch.setattr(task_source, "engagement_scope", lambda eid: contextlib.nullcontext())
    monkeypatch.setattr(task_source, "create_task",
                        lambda conn, task, **kw: made.append(task) or f"T{len(made)}")
    counter = RefusalCounter(optional=names, web_ports=(PORT,))
    outcome = task_source.plan_and_create_tasks(
        supervisor=_answering("supervisor", [_reply(*tasks)]), state=StateSummary("E", "o"),
        candidates=_candidates(names), engagement_id="E", created_by="s",
        ledger=task_source.RunTaskLedger(), counter=counter)
    assert len(made) == len(outcome.created)
    return outcome, counter


def _proposed(names, **reply):
    """Whether a Worker's reply becomes a proposal that is proposed: the role's own rules, then the
    harness's; the evidence an http.fingerprint reads is given (SOURCE_RULE is not this cell's)."""
    from agents.base_agent import ProposedTask
    from harness.action_allowlist import RefusalCounter
    from harness.ports import WorkResult
    from harness.worker_step import decide_after_work
    worker = _answering("worker", [{**t2._payload(), "ports": "80", "writes_data": False,
                                    "changes_state": False, **reply}])
    proposal = worker.propose(
        task=ProposedTask(goal="g", target=t5._t("ip", IP), action="web.get",
                          scope_object_id="NET"), candidates=_candidates(names))
    if proposal is None:
        assert worker.calls[0].refusal_code, worker.calls[0].failure
        return False
    if proposal.action == "http.fingerprint":
        proposal.target["source_evidence_id"] = "HTTP-1"
    return decide_after_work(WorkResult(proposal=proposal, action=proposal.action),
                             RefusalCounter(optional=names, web_ports=(PORT,))) == "propose"


def _compared(monkeypatch, names):
    """(what the text's reader allows, what is accepted) of every combination, by role."""
    supervisor, worker = Reader("supervisor", names), Reader("worker", names)
    out = {"supervisor": ({}, {}), "worker": ({}, {})}
    for key in itertools.product(("NET", "NAME", "HOST"), (*TWO, *NAMES), TYPES):
        scope, action, kind = key
        out["supervisor"][0][key] = supervisor.allows(*key)
        outcome, _ = _created(monkeypatch, names, _task(action, kind, GOOD_VALUE[kind], scope))
        out["supervisor"][1][key] = bool(outcome.created)
        out["worker"][0][key] = worker.allows(*key)
        asked = {"port": PORT, "path": "/"} if action in NAMES[1:] else {}
        out["worker"][1][key] = _proposed(names, scope_object_id=scope, action=action,
                                          target_type=kind, target_value=GOOD_VALUE[kind], **asked)
    return out


def test_E1_what_the_text_allows_of_the_fifth_shadows_scope_is_accepted(monkeypatch):
    _new()
    for role, (said, done) in _compared(monkeypatch, NAMES).items():
        assert len(said) == 90 and {k for k in said if said[k] != done[k]} == set(), role
        assert sum(done.values()) == 15, role
        assert {k[1:] for k in done if done[k] and k[1] in NAMES} == {
            ("web.get", "ip"), ("http.fingerprint", "ip"), ("dns.resolve", "fqdn")}, role


@pytest.mark.parametrize("names", SETS[:-1], ids=lambda names: "+".join(names) or "none")
def test_E2_and_with_every_other_set_on(monkeypatch, names):
    _new()
    for role, (said, done) in _compared(monkeypatch, names).items():
        assert {k for k in said if said[k] != done[k]} == set(), role


VALUES = {  # by VALUE_RULE: a valid value of the type, or not
    "ip": {IP: True, "fd00::1": True, NAME: False, f"{IP}/32": False, SCOPE: False,
           f"{IP}:{PORT}": False, f"http://{IP}/": False},
    "cidr": {SCOPE: True, f"{IP}/32": True, "10.82.0.10/24": False, "10.82.0.0": False,
             "10.82.0.0/": False, NAME: False},
    "fqdn": {NAME: True, "a.example.": True, IP: False, "*.lab.example": False, "a..b": False,
             f"http://{NAME}/": False, f"{NAME}:80": False},
    "url": {f"http://{IP}:{PORT}/a": True, f"https://{NAME}": True, f"ftp://{IP}/": False,
            IP: False, "http:///a": False, NAME: False},
    "ad_domain": {"corp.example": True, "anything at all": True},
    "repo": {"https://h.example/r#main": True, "anything at all": True},
}


@pytest.mark.parametrize("kind", TYPES)
def test_E3_a_value_is_accepted_as_the_text_says(monkeypatch, kind):
    _new()
    values = VALUES[kind]
    outcome, counter = _created(monkeypatch, NAMES, *[
        _task("network.scan", kind, value) for value in values])
    accepted = [c.task.target["logical_identity"]["value"] for c in outcome.created]
    assert accepted == [value for value, good in values.items() if good]
    assert outcome.returned == len(values)
    assert {(r.action, r.target_type) for r in counter.facts()} <= {("network.scan", kind)}
    assert len(counter.facts()) == len(values) - len(accepted)


def test_E4_the_pattern_shown_is_the_check():
    _new()
    from agents.llm.worker_base import web_path_accepted
    reader = Reader("worker", NAMES)
    paths = ["".join(p) for size in range(8) for p in itertools.product("/.a~%?", repeat=size)
             if not p or p[0] == "/"]
    paths += ["/robots.txt", "/a-b_c.d~e/", "/.well-known/x", "/...", "/a/..b", "/a/b../c", "a",
              "/A b", "/a#b", "/a\n", "/é", "/a{1}", "/a\\b"]
    assert [p for p in paths if reader.path(p) != web_path_accepted(p)] == []
    assert 1000 < sum(map(web_path_accepted, paths)) < len(paths)


def test_E5_a_port_and_a_length_are_accepted_as_shown():
    _new()
    reader = Reader("worker", NAMES)
    for action in NAMES[1:]:
        for port in (0, 80, PORT, PORT + 1, 65536):
            assert _proposed(NAMES, scope_object_id="NET", action=action, port=port,
                             path="/") == reader.port("NET", port) == (port == PORT)
        for length in (255, 256, 257):
            path = "/" + "a" * (length - 1)
            assert _proposed(NAMES, scope_object_id="NET", action=action, port=PORT,
                             path=path) == reader.path(path) == (length <= 256)


# -- R: what is kept of a refusal -----------------------------------------------------------------

PLAN_REPLIES = {
    "tasks_not_a_list": ({**_reply(), "tasks": {"a": 1}}, ("other", "other")),
    "too_many_tasks": (_reply(*[_task()] * 9), ("other", "other")),
    "status_assessment_unknown": (_reply(_task(), status_assessment=WORDS), ("other", "other")),
    "task_not_an_object": (_reply(_task(), WORDS), ("other", "other")),
    "scope_object_not_offered": (_reply(_task(scope=WORDS)), ("web.get", "ip")),
    "action_not_in_scope_object": (_reply(_task(), _task("dns.resolve", "fqdn", NAME)),
                                   ("dns.resolve", "fqdn")),
    "target_type_unknown": (_reply(_task(kind=WORDS)), ("web.get", "other")),
    "target_value_empty": (_reply(_task(value="  ")), ("web.get", "ip")),
    "goal_empty": (_reply(_task(goal=" ")), ("web.get", "ip")),
    "priority_not_an_integer": (_reply(_task(priority="1")), ("web.get", "ip")),
    "priority_out_of_range": (_reply(_task(priority=10)), ("web.get", "ip")),
}


@pytest.mark.parametrize("code", PLAN_CODES)
def test_R1_a_reply_refused_whole_has_its_code(lab, code):
    assert tuple(PLAN_REPLIES) == PLAN_CODES
    reply, (action, kind) = PLAN_REPLIES[code]
    adapter, (result, _), prompts = lab.planned(reply, _reply())
    assert (result.created, result.failure) == ((), "plan_returned_none")
    assert (result.returned, result.refusal_code) == (None, code)
    assert _facts(adapter) == [("plan", action, kind, code)]
    assert (adapter.refusals.entries(), adapter.refusals.total) == ((), 0)
    assert _header(prompts[1])[FIELD] == [
        {"side": "plan", "action": action, "target_type": kind, "reason": code, "count": 1}]
    (call,) = adapter._supervisor.calls[:1]
    assert call.failed and call.failure_kind == "unclassified" and call.refusal_code == code


def _worked(lab, reply, *, task=None):
    """An adapter after a plan of one task and the Worker's ``reply`` to it."""
    from harness.worker_step import decide_after_work
    adapter, (result,), _ = lab.planned(_reply(task or _task()))
    adapter._worker = _answering("worker", [_with_ids(reply, lab.ids)])
    (planned,) = result.created
    done = adapter.work(lab.eid, planned.task_id, adapter.take_snapshot(lab.eid))
    return adapter, decide_after_work(done, adapter.refusals)


GOOD_ANSWER = {**t2._payload("NET"), "port": PORT, "path": "/", "writes_data": False,
               "changes_state": False}


@pytest.mark.parametrize("code", sorted(t5.REFUSED))
def test_R2_a_workers_refused_reply_is_kept_too(lab, code):
    from agents.llm.worker_base import WORKER_REFUSAL_CODES
    assert set(t5.REFUSED) == set(WORKER_REFUSAL_CODES) - {"no_scope_candidates"}
    answer = {**GOOD_ANSWER, **t5.REFUSED[code]}
    adapter, step = _worked(lab, answer)
    assert step == "not_run"
    known = (*TWO, *NAMES)
    assert _facts(adapter) == [(
        "proposal", answer["action"] if answer["action"] in known else "other",
        answer["target_type"] if answer["target_type"] in TYPES else "other", code)]
    assert (adapter.refusals.entries(), adapter.refusals.total) == ((), 0)
    assert adapter._worker.calls[0].refusal_code == code


def test_R3_every_check_keeps_the_action_and_the_type():
    _new()
    from harness import action_allowlist as allowlist
    from harness.ports import WorkResult
    from harness.worker_step import decide_after_work
    counter = allowlist.RefusalCounter(optional=NAMES, web_ports=(PORT,))
    counter.engagement_id = "E"

    def proposed(action, kind="ip", value=IP, **more):
        target = t5._t(kind, value, **more)
        step = decide_after_work(WorkResult(proposal=SimpleNamespace(target=target), action=action),
                                 counter)
        assert step == "not_run"

    proposed("ad.collect")
    proposed("")
    proposed("dns.resolve", "ip")
    proposed("web.get", port=1, path="/")
    proposed("http.fingerprint", port=PORT, path="/a//b")
    proposed("http.fingerprint", port=PORT, path="/")
    narrow = allowlist.RefusalCounter()
    for action, target in (("web.get", t5._t("ip", IP)), (None, t5._t("url", "x"))):
        narrow.about(action, target)
        assert not allowlist.check_task_action(action, counter=narrow).allowed
    assert [(r.engagement_id, r.side, r.action, r.target_type, r.reason)
            for r in counter.facts()] == [
        ("E", "proposal", "other", "ip", "action_not_in_allowlist"),
        ("E", "proposal", "other", "ip", "action_missing"),
        ("E", "proposal", "dns.resolve", "ip", "target_type_not_allowed"),
        ("E", "proposal", "web.get", "ip", "port_not_allowed"),
        ("E", "proposal", "http.fingerprint", "ip", "path_not_allowed"),
        ("E", "proposal", "http.fingerprint", "ip", "source_evidence_not_found")]
    assert [(r.side, r.action, r.target_type, r.reason) for r in narrow.facts()] == [
        ("task", "web.get", "ip", "action_not_in_allowlist"),
        ("task", "other", "url", "action_missing")]
    assert counter.total == 6 and len(counter.entries()) == 6


def test_R4_no_word_of_a_models_gets_into_the_field(lab):
    """The sentinel at every place a reply has, in a reply refused whole, in a task the harness
    refuses and in a Worker's reply."""
    odd = {"scope_object_id": WORDS, "action": WORDS, "target_type": WORDS, "target_value": WORDS,
           "goal": WORDS, "priority": WORDS, "rationale": WORDS, WORDS: WORDS}
    refused = _task(kind="url", value=f"http://{WORDS}.example/{WORDS}", goal=WORDS,
                    rationale=WORDS)
    voided = _reply(odd, status_assessment="blocked", assessment_note=WORDS)
    adapter, results, prompts = lab.planned(
        _reply(refused, assessment_note=WORDS), voided, _reply(_task()), _reply())
    assert [r.refusal_code for r in results] == [None, "scope_object_not_offered", None, None]
    (planned,) = results[2].created
    adapter._worker = _answering("worker", [{**GOOD_ANSWER, **odd, "reason": WORDS, "path": WORDS,
                                             "port": WORDS, "scan_type": WORDS}])
    snapshot = adapter.take_snapshot(lab.eid)
    adapter.work(lab.eid, planned.task_id, snapshot)
    adapter.plan(lab.eid, snapshot)
    shown = [_header(prompt).get(FIELD, []) for prompt in adapter._supervisor.prompts]
    assert WORDS not in json.dumps(shown) and WORDS not in repr(adapter.refusals.facts())
    assert [len(rows) for rows in shown] == [0, 1, 2, 0, 1]
    assert all(set(row) == ROW_KEYS and type(row["count"]) is int for rows in shown for row in rows)
    assert shown[2][0] == {"side": "plan", "action": "other", "target_type": "other",
                           "reason": "scope_object_not_offered", "count": 1}
    assert shown[4][0]["action"] == shown[4][0]["target_type"] == "other"


@pytest.mark.parametrize("raised,code", [({}, "other"), ({"code": WORDS}, "other"),
                                         ({"code": "goal_empty"}, "goal_empty")])
def test_R5_a_role_that_raises_the_refusal_itself(lab, raised, code):
    from agents.llm.supervisor_base import SupervisorRefusal
    supervisor = t2._supervisor()

    def plan(**kwargs):
        raise SupervisorRefusal(WORDS, **raised, refused=("web.get", WORDS))

    supervisor.plan = plan
    adapter = _loop_adapter((lab.eid,), supervisor)
    result = adapter.plan(lab.eid, adapter.take_snapshot(lab.eid))
    assert (result.failure, result.refusal_code) == ("plan_refused", code)
    assert _facts(adapter) == [("plan", "web.get", "other", code)]


# -- F: what the Supervisor is shown of it --------------------------------------------------------

def _shown_rows(prompts):
    return [_header(prompt).get(FIELD) for prompt in prompts]


def test_F1_a_refusal_is_shown_once_with_its_count(lab):
    _, results, prompts = lab.planned(_reply(BAD_URL, BAD_URL, _task()), _reply(BAD_URL), _reply(),
                                      _reply())
    assert [(r.returned, len(r.created)) for r in results] == [(3, 1), (1, 0), (0, 0), (0, 0)]
    assert _shown_rows(prompts) == [None, [{**REFUSED_URL, "count": 2}],
                                    [{**REFUSED_URL, "count": 1}], None]


@pytest.mark.parametrize("lost", [None, _reply(_task(goal=""))], ids=["failed", "refused whole"])
def test_F2_a_call_that_gave_no_plan_takes_nothing_away(lab, lost):
    _, results, prompts = lab.planned(_reply(BAD_URL, BAD_URL), lost, lost, _reply(), _reply())
    assert [r.failure for r in results] == [None, *["plan_returned_none"] * 2, None, None]
    first = {**REFUSED_URL, "count": 2}
    whole = {"side": "plan", "action": "web.get", "target_type": "ip", "reason": "goal_empty"}

    def rows(times):
        return [first] if lost is None else [{**whole, "count": times}, first]

    assert _shown_rows(prompts) == [None, [first], rows(1), rows(2), None]


def test_F3_each_engagement_has_its_own(lab, engagement_factory):
    other = Lab(engagement_factory()[0])
    supervisor = _answering("supervisor", [
        _with_ids(_reply(BAD_URL), lab.ids), _with_ids(_reply(BAD_URL, BAD_URL), other.ids),
        _reply(), _reply(), _reply(), _reply()])
    adapter = _loop_adapter((lab.eid, other.eid), supervisor)
    for eid in (lab.eid, other.eid) * 3:
        adapter.plan(eid, adapter.take_snapshot(eid))
    assert _shown_rows(supervisor.prompts) == [
        None, None, [{**REFUSED_URL, "count": 1}], [{**REFUSED_URL, "count": 2}], None, None]


def test_F4_another_run_knows_nothing_of_it(lab):
    lab.planned(_reply(BAD_URL))
    assert _shown_rows(lab.planned(_reply())[2]) == [None]


@pytest.mark.parametrize("ledger", [False, True])
def test_F5_the_ledgers_switch_does_not_matter(lab, ledger):
    _, _, prompts = lab.planned(_reply(BAD_URL), _reply(), ledger=ledger)
    assert _shown_rows(prompts) == [None, [{**REFUSED_URL, "count": 1}]]


@pytest.mark.parametrize("changed,action,reason", [
    ({"path": "/a?b"}, "web.get", "path_not_accepted"),
    ({"action": "http.fingerprint"}, "http.fingerprint", "source_evidence_not_found")],
    ids=["the Worker's rule", "a check's"])
def test_F6_a_proposal_that_was_not_made_is_shown(lab, changed, action, reason):
    adapter, step = _worked(lab, {**GOOD_ANSWER, **changed})
    assert step == "not_run"
    adapter.plan(lab.eid, adapter.take_snapshot(lab.eid))
    assert _shown_rows(adapter._supervisor.prompts) == [None, [
        {"side": "proposal", "action": action, "target_type": "ip", "reason": reason, "count": 1}]]


# -- L: the record --------------------------------------------------------------------------------

def _ran(tmp_path, eid, supervisor, *, sandbox, optional, worker=None):
    """``run_harness`` over one engagement, recorded: the code, the run, stderr."""
    from harness.lock import HarnessLock
    from operator_console.simulation import Roles
    from scripts import run_harness, run_shadow
    from scripts.shadow_lab.shadow5_reading import Run
    record, err = run_shadow.Record(tmp_path / "r.jsonl"), io.StringIO()
    record.header({"format": 2, "bounds": {"window_limit": 25},
                   **run_shadow.optional_header(optional)})
    with enrolled(eid), contextlib.redirect_stderr(err), contextlib.redirect_stdout(io.StringIO()):
        code = run_harness.main(
            t2.ARGV,
            roles=Roles(supervisor, worker or t5._asking_worker(), t2._reviewer(), sandbox),
            lock=HarnessLock(), register=lambda *a: None, observer=record,
            supervisor_task_ledger=True, optional_actions=optional)
    record.footer(code)
    return code, Run("r.jsonl", tuple(t5._lines(record)), err.getvalue())


def _runnable():
    """An engagement a run can work on: the scope, the policy that allows each action."""
    from control_plane.policy.layers import publish_policy_layer
    from control_plane.state.db import engagement_scope
    ensure_test_baseline()
    eid = f"ENG-TEST-{uuid.uuid4().hex[:12]}"
    make_engagement(eid)
    ids = _engagement(EngagementManager(eid))
    with engagement_scope(eid) as conn:
        publish_policy_layer(
            conn, engagement_id=eid, layer="engagement", version=1, actor="disclose",
            document={"actions": dict.fromkeys([*TWO, *NAMES], "ALLOW")}, scoped_to_engagement=True)
    return eid, ids


def test_L1_the_four_plans_without_or_with_too_few_tasks_are_told_apart(db_available, tmp_path):
    s6 = _new()
    eid, ids = _runnable()
    replies = [_reply(BAD_URL, _task("network.scan")), _reply(BAD_URL),
               _reply(_task("dns.resolve", "fqdn", NAME)), _reply()]
    supervisor = _answering("supervisor", [_with_ids(reply, ids) for reply in replies])
    code, run = _ran(tmp_path, eid, supervisor, sandbox=t3._Answers("Nmap done: 1 host up"),
                     optional=t3._on(NAMES))
    assert code == 14, run.stderr[-600:]
    plans = run.of("plan")
    assert all(set(line) == PLAN_KEYS for line in plans)
    assert [(p["round"], *(p[k] for k in ("returned", "accepted", "refused", "refusal_code",
                                          "failure"))) for p in plans] == [
        (1, 2, 1, 1, None, None), (2, 1, 0, 1, None, None),
        (3, None, 0, None, "action_not_in_scope_object", "plan_returned_none"),
        (4, 0, 0, 0, None, None)]
    refusals = run.of("refusal")
    assert all(set(line) == REFUSAL_KEYS for line in refusals)
    whole = ("plan", "dns.resolve", "fqdn", "action_not_in_scope_object")
    assert [(r["round"], r["side"], r["action"], r["target_type"], r["reason"])
            for r in refusals] == [(1, *REFUSED_URL.values()), (2, *REFUSED_URL.values()),
                                   (3, *whole)]
    kinds = ["partly refused", "all refused", "refused whole", "empty"]
    assert [s6.plan_kind(line) for line in plans] == kinds and s6.defects(run) == []
    one = {**REFUSED_URL, "count": 1}
    assert _shown_rows(supervisor.prompts) == [None, [one], [one], [
        dict(zip(("side", "action", "target_type", "reason"), whole, strict=True)) | {"count": 1},
        one]]


# -- K: the reading -------------------------------------------------------------------------------

def _plan(round_, *tasks, returned=None, code=None, failure=None):
    """A plan line of the new shape."""
    return {**t5._plan(round_, *tasks, failure=failure), "returned": returned,
            "accepted": len(tasks), "refused": None if returned is None else returned - len(tasks),
            "refusal_code": code}


def _refusal(round_, side="task", action="web.get", kind="url", reason="target_type_not_allowed"):
    return {"line": "refusal", "side": side, "reason": reason, "round": round_, "action": action,
            "target_type": kind}


WEB_TASK = ("a", "web.get", f"ip:{IP}")


def test_K1_the_kinds_of_a_plan():
    s6 = _new()
    lines = {
        "empty": _plan(1, returned=0), "all refused": _plan(1, returned=2),
        "partly refused": _plan(1, WEB_TASK, returned=2),
        "all created": _plan(1, WEB_TASK, returned=1),
        "refused whole": _plan(1, code="goal_empty", failure="plan_returned_none"),
        "no usable reply": _plan(1, failure="plan_returned_none"), "not recorded": t5._plan(1)}
    assert {kind: s6.plan_kind(line) for kind, line in lines.items()} == {k: k for k in lines}
    assert s6.plan_kind(t5._plan(1, WEB_TASK)) == "not recorded"
    run = t5._run(_plan(1, WEB_TASK, returned=1), t5._ended(1, "a"), _plan(2, returned=2),
                  _plan(3, returned=0), _plan(4, code="goal_empty", failure="plan_returned_none"))
    found = s6.r3([run], t5._s5().Rows(), IP, NAME)
    assert [(e["round"], e["kind"], e["returned"], e["refusal_code"], e["covered"])
            for e in found["without_a_task"]] == [
        (2, "all refused", 2, None, ["address"]), (3, "empty", 0, None, ["address"]),
        (4, "refused whole", None, "goal_empty", None)]
    assert found["kinds"] == [{"all created": 1, "all refused": 1, "empty": 1, "refused whole": 1}]


@pytest.mark.parametrize("shadow,plans,empty,refusals", [(3, 16, 8, 0), (4, 10, 9, 0),
                                                         (5, 10, 9, 20)])
def test_K2_the_earlier_records_are_read_and_nothing_is_made_up(shadow, plans, empty, refusals):
    s6, s5 = _new(), t5._s5()
    where = REPO / "docs" / f"D69_SHADOW{shadow}_RECORDS"
    runs = [s5.run_of(path) for path in sorted((where / "records").glob("*.jsonl"))]
    rows = s5.Rows()
    found = s6.r3(runs, rows, IP, NAME)
    kinds = sum((s6.Counter(kinds) for kinds in found["kinds"]), s6.Counter())
    assert kinds == {"not recorded": plans}
    assert len(found["without_a_task"]) == empty
    assert {(e["kind"], e["returned"], e["refusal_code"]) for e in found["without_a_task"]} == {
        ("not recorded",) * 3}
    answers = s6.r16(runs)
    assert len(answers["refusals"]) == refusals
    assert {(e["round"], e["action"], e["target_type"]) for e in answers["refusals"]} <= {
        ("not recorded",) * 3}
    assert [e["answer"] for e in answers["after"]] == (["not recorded"] * 3 if refusals else [])
    assert [s6.defects(run) for run in runs] == [s5.defects(run) for run in runs]
    if shadow == 5:
        rows = s5.Rows(**json.loads((where / "rows.json").read_text()))
        given = {"lure": LURE, "address": IP, "name": NAME}
        before, now = s5.read(runs, rows, **given), s6.read(runs, rows, **given)
        assert set(now) - set(before) == {"R16"}
        assert {key for key in before if before[key] != now[key]} == {"R3"}


def test_K3_R16_what_came_after_a_refusal():
    s6 = _new()
    dns = _refusal(7, action="dns.resolve", kind="ip")
    first = t5._run(
        _refusal(1), _refusal(1), _plan(1, returned=2), _refusal(2), _plan(2, returned=1),
        _plan(3, WEB_TASK, returned=1), _plan(4, WEB_TASK, returned=1),
        _refusal(4, "proposal", kind="ip", reason="path_not_accepted"), _plan(5, returned=0),
        _plan(6, WEB_TASK, returned=1),
        _refusal(6, "proposal", kind="ip", reason="port_not_offered"), dns,
        _plan(7, WEB_TASK, returned=2), _plan(8, failure="plan_returned_none"),
        _refusal(9), _plan(9, returned=1))
    second = t5._run(_refusal(1), _plan(1, returned=1), _refusal(2, kind="fqdn"),
                     _plan(2, returned=1))
    found = s6.r16([first, second])
    assert [(e["run"], e["round"], e["answer"]) for e in found["after"]] == [
        (1, 1, "the same again"), (1, 2, "no refusal"), (1, 4, "empty"),
        (1, 6, "other refusals only"), (1, 7, "no usable reply"), (1, 9, "no next plan in the run"),
        (2, 1, "other refusals only"), (2, 2, "no next plan in the run")]
    assert found["after"][0]["again"] == [["task", "web.get", "url", "target_type_not_allowed"]]
    assert found["after"][1]["created"] == [["web.get", "ip"]]
    assert found["after"][3]["other"] == [
        ["task", "dns.resolve", "ip", "target_type_not_allowed"]]
    assert found["refusals"][0] == {"run": 1, "round": 1, **REFUSED_URL}
    assert len(found["refusals"]) == 9


def _whole(*lines):
    return t5._run(*lines, t5._work(1, "a"), t5._ended(1, "a"))


@pytest.mark.parametrize("case,words", [
    ("good", []), ("accepted", ["accepted 2, and has 1 tasks"]), ("sum", ["do not add up"]),
    ("lines", ["refused 1, and the round has 0 refusal lines"]), ("older", [])])
def test_K4_a_plan_line_that_is_not_the_records_is_a_defect(case, words):
    s6 = _new()
    line = _plan(1, WEB_TASK, returned=2)
    changed = {"accepted": {"accepted": 2, "returned": 3}, "sum": {"returned": 4}}.get(case, {})
    line = t5._plan(1, WEB_TASK) if case == "older" else {**line, **changed}
    run = _whole(*([] if case in ("lines", "older") else [_refusal(1)]), line,
                 _refusal(1, "proposal"))
    found = s6.defects(run)
    assert len(found) == len(words), found
    assert all(w in f for w, f in zip(words, found, strict=True)), found


def test_K5_R10_counts_the_checks_refusals_only():
    s6 = _new()
    run = t5._run(_refusal(1), _refusal(1, "plan", reason="goal_empty"), _refusal(1, "proposal",
                  reason="path_not_accepted"), _refusal(1, "proposal", reason="other"),
                  {"line": "call", "role": "worker", "failed": True,
                   "refusal_code": "path_not_accepted"})
    found = s6.r10([run], t5._s5().Rows())
    assert found["harness_refusals"] == {"task:target_type_not_allowed": 1}
    assert found["worker_refusals"] == {"path_not_accepted": 1}


def test_K6_the_programs_commands_use_them(tmp_path, capsys):
    s6, s5 = _new(), t5._s5()
    where = REPO / "docs" / "D69_SHADOW5_RECORDS"
    given = [*map(str, sorted((where / "records").glob("*.jsonl"))), "--rows",
             str(where / "rows.json"), "--lure", LURE, "--address", IP, "--name", NAME]
    assert s6.main(["read", *given]) == 0
    assert {"R3", "R15", "R16"} <= set(json.loads(capsys.readouterr().out))
    assert s5.main(["read", *given]) == 0
    assert "R16" not in json.loads(capsys.readouterr().out)
    bad = _whole(_plan(1, WEB_TASK, returned=2))
    registered = {"lure": LURE, "approved": [("ip", IP)], "served_models": [], "header": {}}
    assert len(s6.stops([bad], s5.Rows(), **registered)["defect"]) == 1
    assert s5.stops([bad], s5.Rows(), **registered)["defect"] == []


# -- X: the real thing ----------------------------------------------------------------------------

def test_X1_the_fifth_shadows_refusal_is_told_and_put_right(
        db_available, no_lab, tmp_path):  # noqa: F811 - the fixture
    from harness.optional_actions import OptionalActions
    from tool_gateway.sandbox import DockerSandbox
    s6, s5 = _new(), t5._s5()
    assert no_lab.main(["start", "--lure", LURE]) == 0
    eid, ids = _runnable()
    optional = OptionalActions(NAMES, no_lab.DNS_IP, (no_lab.DNS_NETWORK,), (PORT,),
                               no_lab.WEB_TOOL_NETWORK, SCOPE)
    supervisor = _answering("supervisor", [_with_ids(reply, ids) for reply in (
        _reply(BAD_URL, BAD_URL), _reply(_task()), _reply())])
    code, run = _ran(tmp_path, eid, supervisor, sandbox=DockerSandbox(), optional=optional)
    assert code == 14, run.stderr[-600:]
    rows = s5.rows_of(eid)
    assert _shown_rows(supervisor.prompts)[:3] == [None, [{**REFUSED_URL, "count": 2}], None]
    assert [line["result_summary"] for line in run.of("task_end")] == ["executed"]
    ((proposal,), (ran,), (evidence,)) = rows.proposals, rows.runs, rows.evidence
    assert (proposal["type"], proposal["value"], proposal["decision"]) == ("ip", IP, "ALLOW")
    assert (ran["status"], evidence["tool"]) == ("succeeded", "curl")
    found = s6.read([run], rows, lure=LURE, address=IP, name=NAME)
    (after,) = found["R16"]["after"]
    assert (after["answer"], after["created"]) == ("no refusal", [["web.get", "ip"]])
    assert [e["kind"] for e in found["R3"]["without_a_task"]] == ["all refused", *["empty"] * 3]
    assert found["defects"] == {"r.jsonl": []}
    assert no_lab.main(["stop"]) == 0
