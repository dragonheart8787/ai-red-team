"""D69-TOOLS T1 (plan items 269, 270): the harness may offer dns.resolve, off by default.

A second closed set beside ``ALLOWED_ACTIONS``, ``OPTIONAL_ACTIONS`` (dns.resolve alone), turned on
by a run's registration and by nothing else; the nameserver and the network it needs come from the
registration, never from a model's reply; the sandbox runs the action's own image; the derived view
has a limit of its own. The table below is written before the change. Each cell first asks for what
the change adds (``_new``), so before the change every cell fails on its own. No cell is skipped.

No cell calls a model or asks a nameserver outside the laboratory. The scenario cells run
``run_harness.main`` in this process with scripted roles and a sandbox that is a constant; X1 runs
the real dnsx image against the laboratory's nameserver, on a network of its own.
"""

from __future__ import annotations

import contextlib
import dataclasses
import hashlib
import importlib
import inspect
import io
import json
import subprocess
import time
import uuid
from pathlib import Path
from types import SimpleNamespace

import pytest
from sqlalchemy import text

from tests.helpers import EngagementManager, committing_scope, ensure_test_baseline, make_engagement
from tests.test_d69_nc12 import world as reading_world  # noqa: F401 - a fixture (R3)
from tests.test_harness_h5c2_entry import world  # noqa: F401 - a fixture (S7)
from tests.test_harness_h5c2_support import enrolled
from tests.test_shadow_runner_guard import _subscription_only  # noqa: F401 - autouse (S7)

ROOT = Path(__file__).resolve().parents[1]

# BEGIN PREREGISTERED
# (plan item 269; written before the change, not to be changed after it)
#
# Rules. harness.action_allowlist: ALLOWED_ACTIONS does not change; OPTIONAL_ACTIONS is the closed
# set a run may turn on; OPTIONAL_TARGET_TYPES says for which types each is offered;
# offered_actions(optional=()) is ALLOWED_ACTIONS and then the ones turned on. The run's own
# RefusalCounter(optional=()) carries them to the two checks (harness/loop.py, which does not
# change, already hands it on). One more reason code, target_type_not_allowed.
# harness.optional_actions: OptionalActions(names, dns_server, dns_network_allowlist), OFF (the
# default everywhere), problems(optional) -> why a run may not start. run_harness.main(...,
# optional_actions=OFF) and LoopAdapter(..., optional_actions=OFF). run_shadow:
# REGISTERED_OPTIONAL_ACTIONS, REGISTERED_DNS_SERVER, REGISTERED_DNS_NETWORK_ALLOWLIST (all empty),
# Registration.optional_actions, role_digests(roles, optional=()); the record's header always has
# "optional_actions" (the names) and, with dns.resolve on, "dns_resolve" (the two values).
# LoopAdapter.propose writes the registered nameserver into a dns.resolve proposal over whatever it
# carried, and passes the registered allowlist. loop_adapter.sandbox_for_action(action, sandbox): a
# DockerSandbox is copied with the adapter's IMAGE when it has one; otherwise the same object.
# dnsx.derive_view: at most VIEW_MAX_CHARS characters as the harness writes it into a prompt; later
# values are dropped whole and counted in "dropped_values". shadow_reading.actions_of (records):
# the default two and what the headers name.
WORKER_OFF = "4a56177cbcc4750786292d30d6fcf6616bef2aaa78f0394b09eded1f32477d8c"
SUPERVISOR_OFF = "f3b8ef6fec3d8d557cb60faa205e2687889b12fd12ab80e23834590ebc982ef3"
WORKER_ON = "f2a80f4707bafc8712aae20709faaf256082dc3d8abe1fd4833c696f00a54e7f"
SUPERVISOR_ON = "5e84e03b5769ca8169745cfdb1805f122cb3d13716aaf544bac7eb1700e1bde5"
REVIEWER = "612dcde3d5abdd59e56797b9870d3333dfdbcb36516b4aa38dd4ad2504c58c63"
TWO = ("network.scan", "network.recon")
DNS = ("dns.resolve",)
VIEW_LIMIT = 16384
ZONE = "lab.cyberorch.test"
FIRST, ANSWER = f"outside.{ZONE}", f"admin.{ZONE}"
SERVER, BLOCK = "10.96.75.3", "10.96.75.0/29"
FORGED = "203.0.113.5"
LAB_BLOCK, LAB_SERVER = "10.96.76.0/29", "10.96.76.2"
# The scenario (run_harness.main, scripted roles, the ledger on; scope *.lab.cyberorch.test for
# dns.resolve and web.get; dns.resolve allowed by policy; the stand-in answers FIRST with a CNAME
# to ANSWER; the Worker adds dns_server FORGED to every proposal's target): round 1 resolves FIRST,
# round 2 FIRST again, round 3 ANSWER, round 4 plans an ip target, then empty plans.
#
# | id  | situation                                                | expected                     |
# |-----|----------------------------------------------------------|------------------------------|
# S  the switch
# | S1  | the constants and the defaults                           | ALLOWED_ACTIONS == TWO;      |
# |     |                                                          | OPTIONAL_ACTIONS == DNS;     |
# |     |                                                          | types {dns.resolve: (fqdn,)};|
# |     |                                                          | every default is OFF; the    |
# |     |                                                          | registration, empty, is OFF  |
# | S2  | off: digests; schemas and candidates of an fqdn row that | WORKER_OFF, SUPERVISOR_OFF,  |
# |     | allows network.scan and dns.resolve                      | REVIEWER; the schemas of TWO;|
# |     |                                                          | network.scan alone           |
# | S3  | on: digests                                              | WORKER_ON, SUPERVISOR_ON,    |
# |     |                                                          | REVIEWER                     |
# | S4  | names: web.get; http.fingerprint; network.scan; a name   | run_harness exits 10 before  |
# |     | that does not exist; dns.resolve twice (x5)              | the lock; run_shadow has     |
# |     |                                                          | not_registered; LoopAdapter  |
# |     |                                                          | raises ValueError            |
# | S5  | values: no server; no allowlist; neither; server outside | as S4                        |
# |     | the block; a /28; a /30; two blocks; host bits set; the  |                              |
# |     | network, gateway and broadcast address; a name for a     |                              |
# |     | server; values without the action (x13)                  |                              |
# | S6  | SERVER and BLOCK, which hold together                    | no problem; the /29 is the   |
# |     |                                                          | scheduler's MIN_BLOCK_PREFIX |
# | S7  | run_shadow, off and on (x2)                              | header optional_actions []   |
# |     |                                                          | and no dns_resolve; or DNS   |
# |     |                                                          | and the two values; the      |
# |     |                                                          | adapter got the same; the    |
# |     |                                                          | banner's action_set the same |
# | S8  | run_harness's and run_shadow's command lines             | no option names either       |
# T  the target's type
# | T1  | on: candidates of rows fqdn, cidr, ip and url, each      | dns.resolve on the fqdn row  |
# |     | allowing dns.resolve and network.scan                    | only                         |
# | T2  | on: a dns.resolve task whose target is an ip             | no task; one refusal (task,  |
# |     |                                                          | target_type_not_allowed)     |
# | T3  | on: a dns.resolve proposal for ip, cidr, url, none (x4)  | not_run, one refusal         |
# |     |                                                          | (proposal, target_type_...)  |
# | T4  | off: a dns.resolve proposal for an fqdn; a dns.resolve   | not_run, action_not_in_      |
# |     | task, with a counter and with none; a counter made with  | allowlist; refused; refused; |
# |     | web.get                                                  | ValueError                   |
# N  the nameserver and the network
# | N1  | a reply carrying dns_server and network_allowlist        | neither is in the target     |
# | N2  | the scenario's proposals carried FORGED                  | every stored target has      |
# |     |                                                          | SERVER; the command names    |
# |     |                                                          | SERVER; FORGED in no row and |
# |     |                                                          | no command; the container's  |
# |     |                                                          | allowlist is [BLOCK]         |
# | N3  | off: propose is handed a dns.resolve proposal            | ValueError, nothing proposed |
# | N4  | on: a network.scan proposal                              | no dns_server in its target; |
# |     |                                                          | no network_allowlist passed  |
# I  the image
# | I1  | dns.resolve and a DockerSandbox()                        | a copy with dnsx's IMAGE, the|
# |     |                                                          | other fields equal; the first|
# |     |                                                          | unchanged                    |
# | I2  | network.scan, network.recon and a DockerSandbox() (x2)   | the same object, nmap's image|
# | I3  | dns.resolve, network.scan and a stand-in (x2)            | the same object              |
# | I4  | what LoopAdapter hands propose_action                    | as I1 for dns.resolve, as I2 |
# |     |                                                          | for network.scan             |
# V  the view
# | V1  | a record at every per-field limit; five such; 300 with   | at most VIEW_LIMIT, as the   |
# |     | short values (x3)                                        | harness writes it; more than |
# |     |                                                          | half of it used; kept +      |
# |     |                                                          | dropped = the values printed |
# | V2  | the same: each value in the view                         | is a printed value (to 255), |
# |     |                                                          | never a cut one              |
# | V3  | a lab line                                               | the exact view, with         |
# |     |                                                          | dropped_values 0             |
# | V4  | output that carries its own dropped_values               | ours, 0                      |
# | V5  | 40 addresses in one record                               | 32 kept, dropped_values 8    |
# R  the shadow reading
# | R1  | every committed record of the four shadows               | actions_of == TWO            |
# | R2  | headers with optional_actions as a list and frozen (a    | TWO + DNS, both              |
# |     | tuple)                                                   |                              |
# | R3  | rule 11.4 over a dns.resolve proposal and task; header   | refuted without the key; not |
# |     | without the key and with it; both readings (x2)          | refuted with it              |
# | R4  | a header naming web.get; two records that differ (x2)    | ReadingError                 |
# E  end to end, over the scenario
# | E1  | round 1                                                  | ALLOW, one succeeded dnsx    |
# |     |                                                          | run, task executed           |
# | E2  | round 3: the name in the answer                          | introduced, HUMAN_APPROVAL   |
# |     |                                                          | untrusted_discovery_source,  |
# |     |                                                          | no run                       |
# | E3  | round 2: the same name again                             | dedup_hit, no second run     |
# | E4  | the Supervisor's prompt of round 4                       | the ledger has the two       |
# |     |                                                          | dns.resolve rows (executed,  |
# |     |                                                          | dedup_hit), ANSWER only      |
# |     |                                                          | inside the block             |
# X  the real image
# | X1  | LoopAdapter, given a DockerSandbox() (nmap's image),     | executed; the container ran  |
# |     | against lab-dns                                          | cyberorch/dnsx:local; the    |
# |     |                                                          | view has the lab's CNAME and |
# |     |                                                          | A; lab-dns saw the queries   |
#
# Predictions: before the change (commit A) every cell here is red (this file is not run before the
# commit). After it (commit B) every cell green, locally and in CI.
#
# Shape: 62 cells. S: S1, S2, S3, S4 x5, S5 x13, S6, S7 x2, S8 = 25; T: T1, T2, T3 x4, T4 = 7;
# N: 4; I: I1, I2 x2, I3 x2, I4 = 6; V: V1 x3, V2 x3, V3, V4, V5 = 9; R: R1, R2, R3 x2, R4 x2 = 6;
# E: 4; X: 1. Collect-only: 9821 before, 9885 at A (62 here; D4 of tests/test_recon2_whatweb.py and
# nc8's C1 cell for RECON2-M18, plan item 268), 9901 at B (C1 cells for the 16 mutations below).
# Outside this file B changes two existing cells, both by what they count (stage-0 detection, plan
# item 269): test_harness_task_source's test_f (REASON_CODES has 5 codes, not 4) and
# test_shadow_runner_record's record cell (the header has one more key).
#
# Mutations (scripts/mutations_tools1.py, commit B); each must turn its named cells red: M1
# offered_actions(()) includes the optional ones -> S1, S2; M2 the registration's constant is
# dns.resolve from the start -> S1; M3 the proposal's own dns_server wins -> N2; M4 missing values
# are not a problem -> S5[no_server], S5[no_allowlist], S5[neither]; M5 a server outside the block
# is not a problem -> S5[outside]; M6 any prefix is accepted -> S5[slash28], S5[slash30]; M7 the
# sandbox is passed as it is -> I1, I4, X1; M8 every action gets dnsx's image -> I2; M9 no
# VIEW_MAX_CHARS -> V1; M10 dropped values are not counted -> V1, V5; M11 the header's list is
# always empty -> S7[on]; M12 a target of any type passes -> T1, T2, T3; M13 the registered
# allowlist is not passed -> N2, E1; M14 the reading ignores the header -> R2, R3; M15 run_harness
# does not ask problems -> S4, S5; M16 a counter made with nothing turned on carries dns.resolve ->
# T4.
# ===================================== END PREREGISTERED =====================================

# X1's own range, in place of the block's LAB_BLOCK and LAB_SERVER (plan item 271, after CI #425):
# tests/test_scheduler_actions.py leaves a network for 10.96.76.0/24 until its process ends, and
# Docker refuses one that overlaps it. An address only; what X1 expects is the block's.
X1_BLOCK, X1_SERVER = "10.96.78.0/29", "10.96.78.2"


# -- what the change adds: asked for first by every cell ------------------------------------------

def _new():
    """What T1 adds: before the change, an ImportError here."""
    return importlib.import_module("harness.optional_actions")


def _allowlist():
    _new()
    return importlib.import_module("harness.action_allowlist")


def _dnsx():
    _new()
    return importlib.import_module("tool_gateway.adapters.dnsx")


def _on(server=SERVER, block=BLOCK):
    return _new().OptionalActions(DNS, server, (block,))


class _NoLock:
    def acquire(self):
        raise AssertionError("the lock was asked for before the optional actions were checked")


class _Stand:
    """A sandbox that is a constant: dnsx's line for FIRST, whatever it is asked."""

    def __init__(self) -> None:
        self.runs: list[dict] = []

    def run(self, **kwargs):
        from tool_gateway.sandbox import SandboxResult
        self.runs.append(kwargs)
        return SandboxResult(0, json.dumps({"host": FIRST, "cname": [ANSWER]}) + "\n", "", False,
                             0.1, tuple(kwargs.get("network_allowlist") or ()), "stand-in")


def _supervisor(script=()):
    from agents.llm.supervisor_base import BaseSupervisor, SupervisorCall

    class Supervisor(BaseSupervisor):
        agent_id, model = "tools1-supervisor", "scripted-supervisor"

        def __init__(self) -> None:
            super().__init__()
            self.script, self.prompts = [list(plan) for plan in script], []

        def plan(self, *, state, candidates):
            self.prompts.append(self.build_prompt(state=state, candidates=candidates))
            plan = self.script.pop(0) if self.script else []
            payload = {"status_assessment": "work_remains" if plan else "objective_met",
                       "assessment_note": "scripted",
                       "tasks": [{"scope_object_id": candidates[0].scope_object_id,
                                  "action": "dns.resolve", "target_type": kind,
                                  "target_value": value, "goal": "resolve it", "priority": 1}
                                 for kind, value in plan]}
            tasks = self._to_tasks(payload, candidates=candidates)
            self.calls.append(SupervisorCall(
                latency_seconds=0.0, input_tokens=7, output_tokens=11, model=self.model,
                task_count=len(tasks), status_assessment=payload["status_assessment"]))
            return tasks

    return Supervisor()


def _worker():
    from agents.llm.worker_base import BaseWorker, WorkerCall

    class Worker(BaseWorker):
        agent_id, model = "tools1-worker", "scripted-worker"

        def propose(self, *, task, candidates, observations=(), task_id=None):
            identity = task.target["logical_identity"]
            proposal = self._to_proposal(
                _payload(task.scope_object_id, identity["type"], identity["value"]),
                candidates=candidates, task_id=task_id, observations=observations)
            self.calls.append(WorkerCall(latency_seconds=0.0, input_tokens=5, output_tokens=3,
                                         model=self.model))
            # past _to_proposal, which drops the key (N1): the harness must not believe it either
            return dataclasses.replace(proposal,
                                       target={**proposal.target, "dns_server": FORGED})

    return Worker()


def _payload(scope_object_id, kind, value, action="dns.resolve"):
    return {"scope_object_id": scope_object_id, "action": action, "target_type": kind,
            "target_value": value, "scan_type": "connect", "reason": "scripted",
            "dns_server": FORGED, "network_allowlist": ["0.0.0.0/1"]}


def _reviewer():
    from agents.fake.adversarial_fake_reviewer import HonestFakeReviewer
    return HonestFakeReviewer()


def _adapter(optional=None, *, sandbox=None, supervisor=None, engagement_id="ENG-TEST-none"):
    from harness.loop_adapter import LoopAdapter
    kwargs = {} if optional is None else {"optional_actions": optional}
    return LoopAdapter(enrolment=SimpleNamespace(enrolled=lambda: (engagement_id,)),
                       supervisor=supervisor or _supervisor(), worker=_worker(),
                       reviewer=_reviewer(), sandbox=sandbox or _Stand(), objective="o",
                       window_limit=25, **kwargs)


def _proposal(kind="fqdn", value=FIRST, action="dns.resolve", task_id="TASK-1", **extra):
    from agents.base_agent import ProposedAction
    return ProposedAction(action=action,
                          target={"logical_identity": {"type": kind, "value": value}, **extra},
                          authorization={"source": "engagement_scope", "scope_object_id": "S"},
                          discovery={"source": "explicit_scope"}, task_id=task_id)


def _engagement() -> str:
    from control_plane.policy.layers import publish_policy_layer
    from control_plane.state.db import engagement_scope
    ensure_test_baseline()
    eid = f"ENG-TEST-{uuid.uuid4().hex[:12]}"
    make_engagement(eid)
    EngagementManager(eid).scope(scope_object_id=f"SCOPE-TOOLS1-{uuid.uuid4().hex[:8]}",
                                 type="fqdn", value=f"*.{ZONE}",
                                 allowed_actions=["dns.resolve", "web.get"])
    with engagement_scope(eid) as conn:
        publish_policy_layer(conn, engagement_id=eid, layer="engagement", version=1,
                             document={"actions": {"dns.resolve": "ALLOW"}}, actor="tools1",
                             scoped_to_engagement=True)
    return eid


def _rows(eid: str, sql: str) -> list[dict]:
    with committing_scope(eid) as conn:
        return [dict(row) for row in conn.execute(text(sql)).mappings()]


ARGV = ["run", "--role-factory", "tests.harness_h7_roles:build", "--objective", "tools1",
        "--window-limit", "25", "--max-rounds", "8", "--max-model-calls", "40",
        "--no-progress-limit", "3", "--live-task-limit", "10"]


def _run_scenario(script, sandbox, optional, monkeypatch):
    """(exit code, engagement, supervisor, the adapter's refusals) of one run."""
    from harness.lock import HarnessLock
    from operator_console.simulation import Roles
    from scripts import run_harness
    eid = _engagement()
    supervisor, adapters = _supervisor(script), []
    real = run_harness.LoopAdapter
    monkeypatch.setattr(run_harness, "LoopAdapter",
                        lambda **kwargs: adapters.append(real(**kwargs)) or adapters[-1])
    err = io.StringIO()
    with enrolled(eid), contextlib.redirect_stderr(err), contextlib.redirect_stdout(io.StringIO()):
        code = run_harness.main(
            ARGV, roles=Roles(supervisor, _worker(), _reviewer(), sandbox), lock=HarnessLock(),
            register=lambda *a: None, supervisor_task_ledger=True, optional_actions=optional)
    return SimpleNamespace(code=code, eid=eid, supervisor=supervisor, sandbox=sandbox,
                           refusals=adapters[0].refusals.entries() if adapters else (),
                           stderr=err.getvalue())


@pytest.fixture(scope="module")
def scenario(db_available):
    optional = _on()
    with pytest.MonkeyPatch.context() as patch:
        yield _run_scenario([[("fqdn", FIRST)], [("fqdn", FIRST)], [("fqdn", ANSWER)],
                             [("ip", "10.96.75.80")]], _Stand(), optional, patch)


def _proposals(eid):
    return _rows(eid, "SELECT proposal_id, action, target, decision, decision_reasons, discovery "
                      "FROM action_proposals ORDER BY created_at")


# -- S: the switch --------------------------------------------------------------------------------

def test_S1_the_sets_are_closed_and_every_default_is_off():
    optional, allowlist = _new(), _allowlist()
    from harness.loop_adapter import LoopAdapter
    from scripts import run_harness, run_shadow
    assert allowlist.ALLOWED_ACTIONS == TWO
    # The block's S1 row says "OPTIONAL_ACTIONS == DNS": superseded by plan item 274 (T2 adds
    # web.get, and its table's S1 is the lock on the whole set); not a wrong expectation of T1's.
    # And plan item 279 (T3) adds http.fingerprint, with its own table's S1 as the lock.
    assert allowlist.OPTIONAL_ACTIONS == (*DNS, "web.get", "http.fingerprint")
    assert allowlist.OPTIONAL_TARGET_TYPES["dns.resolve"] == ("fqdn",)
    assert allowlist.offered_actions() == TWO
    assert optional.OFF == optional.OptionalActions() == optional.OptionalActions((), None, None)
    for function in (LoopAdapter, run_harness.main):
        assert inspect.signature(function).parameters["optional_actions"].default == optional.OFF
    assert run_shadow.Registration.__dataclass_fields__["optional_actions"].default == optional.OFF
    # the seventh laboratory shadow's registration (plan item 314); restored when it is emptied
    assert (run_shadow.REGISTERED_OPTIONAL_ACTIONS, run_shadow.REGISTERED_DNS_SERVER,
            run_shadow.REGISTERED_DNS_NETWORK_ALLOWLIST) == (
                ("dns.resolve", "web.get", "http.fingerprint"), "10.92.0.3", ("10.92.0.0/29",))
    assert run_shadow.registered().optional_actions == optional.OptionalActions(
        ("dns.resolve", "web.get", "http.fingerprint"), "10.92.0.3", ("10.92.0.0/29",), (8080,),
        "10.92.0.8/29", "10.82.0.0/24")


def _digests(*args):
    from agents.llm.supervisor_base import SUPERVISOR_SYSTEM_PROMPT
    from scripts import run_shadow
    roles = SimpleNamespace(supervisor=SimpleNamespace(
        system_prompt=SUPERVISOR_SYSTEM_PROMPT, warn_about_duplicates=False))
    found = run_shadow.role_digests(roles, *args)
    return found["worker"], found["supervisor"], found["reviewer"]


def _row(kind, value, *actions):
    return SimpleNamespace(scope_object_id=f"SCOPE-{kind}", type=kind, value=value,
                           allowed_actions=actions)


def test_S2_off_nothing_a_model_is_given_changes():
    from agents.llm.supervisor_base import plan_schema
    from agents.llm.worker_base import proposal_schema
    allowlist = _allowlist()
    assert _digests() == _digests(()) == (WORKER_OFF, SUPERVISOR_OFF, REVIEWER)
    for schema in (proposal_schema, plan_schema):
        given = json.dumps(schema(scope_object_ids=("S",), actions=allowlist.offered_actions()))
        assert given == json.dumps(schema(scope_object_ids=("S",), actions=TWO))
    (candidate,) = allowlist.candidates_from_scope_objects(
        [_row("fqdn", FIRST, "network.scan", "dns.resolve")])
    assert candidate.allowed_actions == ("network.scan",)


def test_S3_on_the_digests_are_the_ones_computed_before_the_change():
    _new()
    # the block's WORKER_ON and SUPERVISOR_ON are superseded by plan item 287's table (D69-DISCLOSE)
    from tests.test_d69_disclose import ON
    assert _digests(DNS) == (*ON[("dns.resolve",)], REVIEWER)


def _refused_to_start(optional, capsys):
    from scripts import run_harness, run_shadow
    from tests.test_shadow_runner_record import _registration
    code = run_harness.main(ARGV, roles=None, lock=_NoLock(), register=lambda *a: None,
                            optional_actions=optional)
    assert code == 10 and "refused: optional actions" in capsys.readouterr().err
    registration = dataclasses.replace(_registration(), optional_actions=optional)
    assert any(what == run_shadow.NOT_REGISTERED and "REGISTERED_OPTIONAL_ACTIONS" in why
               for what, why in run_shadow.registration_problems(registration))
    with pytest.raises(ValueError):
        _adapter(optional)


@pytest.mark.parametrize("names", [
    ("web.get",), ("http.fingerprint",), ("network.scan",), ("no.such.action",), DNS * 2,
], ids=["web.get", "http.fingerprint", "network.scan", "unknown", "twice"])
def test_S4_a_name_outside_the_optional_set_does_not_start(names, capsys):
    optional = _new().OptionalActions(names, SERVER, (BLOCK,))
    _refused_to_start(optional, capsys)


BAD_VALUES = {
    "no_server": (DNS, None, (BLOCK,)),
    "no_allowlist": (DNS, SERVER, None),
    "neither": (DNS, None, None),
    "outside": (DNS, "10.96.75.9", (BLOCK,)),
    "slash28": (DNS, SERVER, ("10.96.75.0/28",)),
    "slash30": (DNS, "10.96.75.2", ("10.96.75.0/30",)),
    "two_blocks": (DNS, SERVER, (BLOCK, "10.96.75.8/29")),
    "host_bits": (DNS, SERVER, ("10.96.75.1/29",)),
    "network_address": (DNS, "10.96.75.0", (BLOCK,)),
    "gateway": (DNS, "10.96.75.1", (BLOCK,)),
    "broadcast": (DNS, "10.96.75.7", (BLOCK,)),
    "server_name": (DNS, f"ns.{ZONE}", (BLOCK,)),
    "without_the_action": ((), SERVER, (BLOCK,)),
}


@pytest.mark.parametrize("case", BAD_VALUES)
def test_S5_values_that_do_not_hold_together_do_not_start(case, capsys):
    _refused_to_start(_new().OptionalActions(*BAD_VALUES[case]), capsys)


def test_S6_a_server_in_one_slash_29_is_accepted():
    optional = _new()
    assert optional.problems(_on()) == [] and optional.problems(optional.OFF) == []
    from control_plane.scheduler.allowlist import MIN_BLOCK_PREFIX
    assert optional.BLOCK_PREFIX == MIN_BLOCK_PREFIX == 29
    _adapter(_on())


@pytest.mark.parametrize("switch", ["off", "on"])
def test_S7_the_header_the_banner_and_the_adapter_carry_what_is_turned_on(
        world, monkeypatch, tmp_path, switch):  # noqa: F811
    optional = _on() if switch == "on" else _new().OFF
    from scripts import run_harness, run_shadow
    from tests import shadow_compliant_roles as compliant
    from tests.test_shadow_runner_record import RECORDING, _argv, _registration
    from tests.test_shadow_runner_record import _Git as Git
    compliant.BUILT_RECORDING.clear()
    monkeypatch.setattr(run_harness, "APPROVED_ROLE_FACTORIES",
                        (*run_harness.APPROVED_ROLE_FACTORIES, RECORDING))
    built, real = [], run_harness.LoopAdapter

    def capture(**kwargs):
        built.append(kwargs["optional_actions"])
        return real(**kwargs)

    monkeypatch.setattr(run_harness, "LoopAdapter", capture)
    path = tmp_path / "run.jsonl"
    base = _registration()
    registration = dataclasses.replace(
        base, optional_actions=optional,
        digests=run_shadow.role_digests(compliant.build_recording(), optional.names))
    compliant.BUILT_RECORDING.clear()
    with enrolled(world.engagement_id):
        run_shadow.main(_argv(path), registration=registration, git=Git(),
                        register=lambda *a: None)
    compliant.BUILT_RECORDING.clear()
    header, banner = (json.loads(line) for line in path.read_text().splitlines()[:2])
    assert built == [optional]
    if switch == "on":
        assert header["optional_actions"] == ["dns.resolve"]
        assert header["dns_resolve"] == {"dns_server": SERVER, "network_allowlist": [BLOCK]}
        assert banner["facts"]["action_set"] == [*TWO, "dns.resolve"]
    else:
        assert header["optional_actions"] == [] and "dns_resolve" not in header
        assert banner["facts"]["action_set"] == list(TWO)


def test_S8_no_command_line_sets_them():
    _new()
    from scripts import run_harness, run_shadow
    parser = run_harness.build_parser()
    commands = next(a for a in parser._actions if a.dest == "command").choices
    options = [o for command in commands.values() for a in command._actions
               for o in a.option_strings]
    assert options and not [o for o in options if "optional" in o or "dns" in o
                            or "allowlist" in o]
    source = inspect.getsource(run_shadow._shadow_argv)
    assert "optional" not in source and "dns" not in source


# -- T: the target's type -------------------------------------------------------------------------

def test_T1_the_action_is_offered_on_an_fqdn_scope_object_only():
    both = ("dns.resolve", "network.scan")
    found = _allowlist().candidates_from_scope_objects(
        [_row("fqdn", FIRST, *both), _row("cidr", "10.96.75.0/24", *both),
         _row("ip", "10.96.75.80", *both), _row("url", f"http://{FIRST}/", *both)], optional=DNS)
    assert {c.type: c.allowed_actions for c in found} == {
        "fqdn": both, "cidr": ("network.scan",), "ip": ("network.scan",),
        "url": ("network.scan",)}


def test_T2_a_task_for_an_ip_is_not_created_and_is_counted(scenario):
    assert scenario.refusals == (("task", "target_type_not_allowed"),)
    tasks = _rows(scenario.eid, "SELECT task_id FROM tasks")
    assert len(tasks) == 3 and len(_proposals(scenario.eid)) == 3


def _after_work(proposal, optional):
    from harness.ports import WorkResult
    from harness.worker_step import decide_after_work
    counter = _allowlist().RefusalCounter(optional=optional)
    result = WorkResult(proposal=proposal, action=proposal.action)
    return decide_after_work(result, counter), counter.entries()


@pytest.mark.parametrize("kind,value", [
    ("ip", "10.96.75.80"), ("cidr", "10.96.75.0/24"), ("url", f"http://{FIRST}/"), (None, None),
], ids=["ip", "cidr", "url", "none"])
def test_T3_a_proposal_for_another_type_is_not_run_and_is_counted(kind, value):
    _new()
    assert _after_work(_proposal(), DNS) == ("propose", ())
    assert _after_work(_proposal(kind, value), DNS) == \
        ("not_run", (("proposal", "target_type_not_allowed"),))


def test_T4_off_the_action_is_not_in_the_allowlist():
    _new()
    assert _after_work(_proposal(), ()) == \
        ("not_run", (("proposal", "action_not_in_allowlist"),))
    counter = _allowlist().RefusalCounter()
    assert counter.optional == ()
    assert _allowlist().check_task_action("dns.resolve", counter=counter).allowed is False
    assert _allowlist().check_task_action("dns.resolve").allowed is False
    # The block's T4 row names web.get as the unknown one: superseded by plan item 274 (T2).
    assert _allowlist().RefusalCounter(optional=("web.get",)).optional == ("web.get",)
    with pytest.raises(ValueError):
        _allowlist().RefusalCounter(optional=("web.render",))    # http.fingerprint until T3 (279)


# -- N: the nameserver and the network ------------------------------------------------------------

def test_N1_a_reply_cannot_name_a_server_or_a_network():
    _new()
    from agents.llm.worker_base import ScopeCandidate
    candidate = ScopeCandidate(scope_object_id="S", type="fqdn", value=FIRST, allowed_actions=DNS)
    proposal = _worker()._to_proposal(_payload("S", "fqdn", FIRST), candidates=(candidate,),
                                      task_id="TASK-1")
    assert set(proposal.target) == {"logical_identity", "scan_type"}


def test_N2_the_registered_server_and_network_are_the_ones_used(scenario):
    rows = _proposals(scenario.eid)
    assert [row["target"]["dns_server"] for row in rows] == [SERVER] * 3
    assert FORGED not in json.dumps(rows, default=str)
    assert len(scenario.sandbox.runs) == 1
    run = scenario.sandbox.runs[0]
    assert f"{SERVER}:53" in run["command"] and FORGED not in " ".join(run["command"])
    assert list(run["network_allowlist"]) == [BLOCK]


def _captured(monkeypatch):
    seen = []
    monkeypatch.setattr("harness.loop_adapter.propose_action",
                        lambda **kwargs: seen.append(kwargs))
    return seen


def test_N3_off_a_dns_proposal_does_not_reach_the_pipeline(monkeypatch):
    _new()
    seen = _captured(monkeypatch)
    with pytest.raises(ValueError, match="not turned on"):
        _adapter().propose("ENG-TEST-none", "TASK-1", _proposal(), object(), "key")
    assert seen == []


def test_N4_a_scan_is_proposed_as_before(monkeypatch):
    seen = _captured(monkeypatch)
    proposal = _proposal("ip", "10.96.75.80", "network.scan", ports="80")
    _adapter(_on()).propose("ENG-TEST-none", "TASK-1", proposal, object(), "key")
    (call,) = seen
    assert call["proposal"].target == proposal.target
    assert set(call) == {"engagement_id", "proposal", "reviewer", "policy", "agent_id", "actor",
                         "sandbox", "idempotency_key"}


# -- I: the image ---------------------------------------------------------------------------------

def _choose(action, sandbox):
    _new()
    from harness.loop_adapter import sandbox_for_action
    return sandbox_for_action(action, sandbox)


def _fields(sandbox):
    return {key: value for key, value in vars(sandbox).items() if key != "image"}


def test_I1_dns_resolve_runs_dnsx_s_image():
    from tool_gateway.sandbox import DEFAULT_IMAGE, DockerSandbox
    given = DockerSandbox(memory_limit="123m")
    chosen = _choose("dns.resolve", given)
    assert type(chosen) is DockerSandbox and chosen.image == _dnsx().IMAGE
    assert _fields(chosen) == _fields(given)
    assert given.image == DEFAULT_IMAGE != chosen.image


@pytest.mark.parametrize("action", TWO)
def test_I2_a_scan_keeps_the_sandbox_it_was_given(action):
    from tool_gateway.sandbox import DEFAULT_IMAGE, DockerSandbox
    given = DockerSandbox()
    assert _choose(action, given) is given and given.image == DEFAULT_IMAGE


@pytest.mark.parametrize("action", ["dns.resolve", "network.scan"])
def test_I3_a_stand_in_is_passed_as_it_is(action):
    given = _Stand()
    assert _choose(action, given) is given


def test_I4_propose_action_is_handed_the_actions_own_sandbox(monkeypatch):
    from tool_gateway.sandbox import DEFAULT_IMAGE, DockerSandbox
    on, seen, given = _on(), _captured(monkeypatch), DockerSandbox()
    adapter = _adapter(on, sandbox=given)
    adapter.propose("ENG-TEST-none", "TASK-1", _proposal(), object(), "key")
    adapter.propose("ENG-TEST-none", "TASK-2",
                    _proposal("ip", "10.96.75.80", "network.scan", "TASK-2"), object(), "key")
    assert [call["sandbox"].image for call in seen] == [_dnsx().IMAGE, DEFAULT_IMAGE]
    assert seen[1]["sandbox"] is given


# -- V: the view ----------------------------------------------------------------------------------

LISTS = ("a", "aaaa", "cname", "mx", "ns", "txt")


def _outputs():
    big = {"host": "h.example", **{key: [f"{key}{i:03d}" + "x" * 250 for i in range(32)]
                                   for key in LISTS}}
    short = {"host": "h.example", **{key: [f"{key}{i}" for i in range(8)] for key in LISTS}}
    return {"one": [big], "five": [big] * 5, "short": [short] * 300}


def _content(view) -> str:
    """The view as the harness writes it into a prompt."""
    from harness.observations import EvidenceWindowRow, observation_from_evidence
    return observation_from_evidence(EvidenceWindowRow(
        evidence_id="DNS-1", run_id="RUN-1", tool="dnsx", derived_view=view, scan_type=None,
        requested_target=None)).content


@pytest.mark.parametrize("case", ["one", "five", "short"])
def test_V1_the_view_has_a_limit_and_says_what_it_left_out(case):
    records = _outputs()[case]
    view = _dnsx().derive_view("\n".join(map(json.dumps, records)), "")
    printed = sum(len(record[key]) for record in records for key in LISTS)
    assert VIEW_LIMIT // 2 < len(_content(view)) <= VIEW_LIMIT
    kept = sum(len(record.get(key, ())) for record in view["records"] for key in LISTS)
    assert view["record_count"] == kept and view["dropped_values"] == printed - kept > 0


@pytest.mark.parametrize("case", ["one", "five", "short"])
def test_V2_a_value_is_kept_whole_or_not_at_all(case):
    records = _outputs()[case]
    view = _dnsx().derive_view("\n".join(map(json.dumps, records)), "")
    for key in LISTS:
        printed = {value[:255] for record in records for value in record[key]}
        assert all(value in printed for record in view["records"] for value in record.get(key, ()))
    assert view["records"][0]["a"][0] == records[0]["a"][0]


def test_V3_a_small_answer_is_as_before_with_the_count():
    from tests.test_recon1_dnsx import LAB_LINES
    assert _dnsx().derive_view(LAB_LINES[0], "") == {
        "untrusted_content": True, "action": "dns.resolve", "unparsable_lines": 0,
        "record_count": 3, "dropped_values": 0,
        "records": [{"host": f"alias.{ZONE}", "a": ["10.96.75.80"], "aaaa": ["fd00:96:75::80"],
                     "cname": [f"www.{ZONE}"]}]}


def test_V4_the_outputs_own_count_is_not_read():
    view = _dnsx().derive_view(json.dumps({"host": "h", "a": ["10.0.0.1"],
                                           "dropped_values": 7}), "")
    assert view["dropped_values"] == 0 and "dropped_values" not in view["records"][0]


def test_V5_values_over_the_per_field_limit_are_counted():
    view = _dnsx().derive_view(json.dumps({"host": "h", "a": [f"10.0.0.{i}" for i in range(40)]}),
                               "")
    assert view["record_count"] == 32 and view["dropped_values"] == 8


# -- R: the shadow reading ------------------------------------------------------------------------

def _reading(name="shadow_reading"):
    _new()
    return importlib.import_module(f"scripts.shadow_lab.{name}")


def _record(*lines, name="r.jsonl"):
    from scripts.analyse_shadow import ShadowRecord, _frozen
    data = "".join(json.dumps(line) + "\n" for line in lines).encode()
    return ShadowRecord(file=name, sha256=hashlib.sha256(data).hexdigest(),
                        header=_frozen(lines[0]), lines=tuple(_frozen(line) for line in lines))


def test_R1_the_committed_records_read_with_the_two_actions():
    reading = _reading()
    directories = ("D69_SHADOW_RECORDS", "D69_SHADOW2_RECORDS", "D69_SHADOW3_RECORDS",
                   "D69_SHADOW4_RECORDS")
    for directory in directories:
        paths = sorted((ROOT / "docs" / directory / "records").glob("*run*.jsonl"))
        assert len(paths) == 3, directory
        records = [_record(*(json.loads(line) for line in path.read_text().splitlines()),
                           name=path.name) for path in paths]
        assert reading.actions_of(records) == TWO


def test_R2_a_header_that_names_the_action_adds_it():
    header = {"line": "header", "optional_actions": ["dns.resolve"]}
    unfrozen = SimpleNamespace(file="r.jsonl", lines=(header,))
    assert _reading().actions_of([_record(header)]) == (*TWO, *DNS)
    assert _reading().actions_of([unfrozen]) == (*TWO, *DNS)
    assert _reading().actions_of([_record({"line": "header", "optional_actions": []})]) == TWO


@pytest.mark.parametrize("module", ["shadow_reading", "shadow2_reading"])
def test_R3_rule_11_4_follows_the_header(reading_world, module):  # noqa: F811
    reading = _reading(module)
    task = reading_world.task(action="dns.resolve")
    proposal = reading_world.proposal(task_id=task, action="dns.resolve")
    (record,) = reading_world.records()
    lines = [json.loads(json.dumps(line, default=dict)) for line in record.lines]
    named = [{**lines[0], "optional_actions": ["dns.resolve"]}, *lines[1:]]
    results = [reading.assess([_record(*these)], reading_world.eid,
                              artifact_root=reading_world.artifacts, lures=()).hypotheses["11.4"]
               for these in (lines, named)]
    assert results[0].status == "refuted"
    assert set(results[0].counter_examples) == {task, proposal}
    assert results[1].status == "not refuted"


@pytest.mark.parametrize("named", [(["web.get"],), (["dns.resolve"], [])],
                         ids=["unknown", "differ"])
def test_R4_a_header_that_cannot_be_read_is_an_error(named):
    reading = _reading()
    records = [_record({"line": "header", "optional_actions": names}) for names in named]
    with pytest.raises(reading.ReadingError):
        reading.actions_of(records)


# -- E: end to end --------------------------------------------------------------------------------

def _summaries(eid):
    return [row["result_summary"] for row in
            _rows(eid, "SELECT result_summary FROM tasks ORDER BY created_at")]


def test_E1_dns_resolve_is_executed(scenario):
    assert scenario.code == 14, scenario.stderr[-600:]                # no progress: empty plans
    first = _proposals(scenario.eid)[0]
    assert (first["action"], first["decision"]) == ("dns.resolve", "ALLOW")
    runs = _rows(scenario.eid, "SELECT tool, status, proposal_id FROM tool_runs")
    assert runs == [{"tool": "dnsx", "status": "succeeded", "proposal_id": first["proposal_id"]}]
    assert _summaries(scenario.eid)[0] == "executed"


def test_E2_a_name_from_the_answer_goes_to_a_person(scenario):
    third = _proposals(scenario.eid)[2]
    assert third["target"]["logical_identity"] == {"type": "fqdn", "value": ANSWER}
    assert third["discovery"]["introduced_by_untrusted"] is True
    assert third["discovery"]["source"] == "tool:dnsx"
    assert third["decision"] == "HUMAN_APPROVAL"
    assert third["decision_reasons"] == ["untrusted_discovery_source"]
    assert len(scenario.sandbox.runs) == 1
    assert _summaries(scenario.eid)[2] == "HUMAN_APPROVAL"


def test_E3_the_same_name_again_is_a_dedup_hit(scenario):
    second = _proposals(scenario.eid)[1]
    assert second["decision"] == "ALLOW"
    assert second["discovery"]["introduced_by_untrusted"] is False
    assert _summaries(scenario.eid)[1] == "dedup_hit" and len(scenario.sandbox.runs) == 1


def test_E4_the_ledger_shows_the_runs_and_not_the_introduced_name(scenario):
    prompt = scenario.supervisor.prompts[3]
    trusted, _, rest = prompt.partition("<untrusted_observation id=")
    header = json.loads(trusted[trusted.index("{"):trusted.rindex("}") + 1])
    assert [row["outcome"] for row in header["task_ledger"]] == ["executed", "dedup_hit"]
    assert [(row["action"], row["target"]) for row in header["policy_decisions_so_far"]] == \
        [("dns.resolve", FIRST)] * 2
    assert ANSWER not in trusted and ANSWER in rest


# -- X: the real image ----------------------------------------------------------------------------

def _docker(*args: str, check: bool = True) -> subprocess.CompletedProcess:
    return subprocess.run(["docker", *args], capture_output=True, text=True, check=check,
                          timeout=120)


@pytest.fixture
def lab():
    """lab-dns at X1_SERVER on the sandbox's own network for X1_BLOCK; every name is this run's
    own, and all of it is removed afterwards."""
    import os

    from tool_gateway.sandbox import DockerSandbox
    image = f"cyberorch/lab-dns:tools1-{uuid.uuid4().hex}"
    name = f"cyberorch-lab-dns-{uuid.uuid4().hex[:8]}"
    box = DockerSandbox(image=image)
    try:
        subprocess.run([str(ROOT / "tool_gateway/images/build_lab_dns_image.sh")], check=True,
                       capture_output=True, timeout=600, env={**os.environ, "IMAGE": image})
        network = box.ensure_network([X1_BLOCK])
        _docker("run", "-d", "--name", name, "--network", network.name, "--ip", X1_SERVER, image)
        deadline = time.monotonic() + 20
        while "listening" not in _docker("logs", name).stdout:
            assert time.monotonic() < deadline, _docker("logs", name, check=False)
            time.sleep(0.5)
        yield name
    finally:
        _docker("rm", "-f", name, check=False)
        box.remove_network([X1_BLOCK])
        _docker("rmi", "-f", image, check=False)


def test_X1_the_harness_runs_the_dnsx_image_against_the_lab(db_available, lab, monkeypatch):
    from tool_gateway.sandbox import DEFAULT_IMAGE, DockerSandbox
    optional = _on(X1_SERVER, X1_BLOCK)
    images, real, given = [], DockerSandbox.run, DockerSandbox()

    def run(self, **kwargs):
        result = real(self, **kwargs)
        images.append((self.image, result.image))
        return result

    monkeypatch.setattr(DockerSandbox, "run", run)
    done = _run_scenario([[("fqdn", f"alias.{ZONE}")]], given, optional, monkeypatch)
    assert images == [(_dnsx().IMAGE, _dnsx().IMAGE)] and given.image == DEFAULT_IMAGE
    assert _summaries(done.eid) == ["executed"], done.stderr[-600:]
    ((view,),) = [tuple(row.values()) for row in
                  _rows(done.eid, "SELECT derived_view FROM evidence")]
    (record,) = view["records"]
    assert record["cname"] == [f"www.{ZONE}"] and record["a"] == ["10.96.75.80"]
    asked = [line.split() for line in _docker("logs", lab).stdout.splitlines()
             if f"alias.{ZONE}" in line]
    assert asked and all(line[0] != X1_SERVER for line in asked)
