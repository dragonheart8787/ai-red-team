"""D69-TOOLS T3 (plan items 279, 280): the harness may offer http.fingerprint, off by default.

The third member of ``OPTIONAL_ACTIONS``, and only beside web.get, whose ports it shares. The Worker
proposes a port and a path; the evidence that is read is the harness's choice, the newest answer of
the same URL in the same engagement, and dispatch asks every one of its own checks of it again. The
table below is written before the change. Each cell first asks for what the change adds (``_new``),
so before the change every cell fails on its own. No cell is skipped.

No cell calls a model or asks a host outside the laboratory. Most cells use a sandbox that is a
constant; X1 runs the real egress proxy, curl and whatweb against an origin of the laboratory.
"""

from __future__ import annotations

import contextlib
import dataclasses
import importlib
import io
import json
import time
import uuid
from pathlib import Path
from types import SimpleNamespace

import pytest

from tests import test_tools2_web_harness as t2
from tests.helpers import EngagementManager, ensure_test_baseline, make_engagement
from tests.test_harness_h5c2_support import enrolled
from tests.test_recon2_whatweb import MEASURED
from tests.test_shadow_runner_guard import _subscription_only  # noqa: F401 - autouse (S4)

# BEGIN PREREGISTERED
# (plan item 279; written before the change, not to be changed after it)
#
# Rules. harness.action_allowlist: OPTIONAL_ACTIONS is exactly NAMES, OPTIONAL_TARGET_TYPES TYPES,
# OPTIONAL_SCOPE_TYPES SCOPES; the eighth reason code is source_evidence_not_found
# (check_source_evidence, asked last by decide_after_work). harness.optional_actions:
# http.fingerprint without web.get is a problem; it has no value of its own. worker_base:
# WEB_REQUEST_ACTIONS is web.get and http.fingerprint, held to the same port and path rules by the
# same code; there is no field for an evidence id. harness.source_evidence:
# resolve_source_evidence(conn, *, target_type, target_value, port, path) -> the id of the newest
# web.get evidence of the same URL in the connection's engagement whose run succeeded, whose output
# was not truncated and whose view has no egress_proxy_answer, or None; source_of(engagement_id,
# target). LoopAdapter.work drops the source_evidence_id a proposal carried and writes the one
# found; propose uses that one and no other. dispatch.fingerprint_source does not change.
# task_ledger: an http.fingerprint's decision has port and path_ref as a web.get's has, and
# source_evidence_refused is one of the reasons after "not_executed:".
NAMES = ("dns.resolve", "web.get", "http.fingerprint")
TYPES = {"dns.resolve": ("fqdn",), "web.get": ("ip",), "http.fingerprint": ("ip",)}
SCOPES = {"dns.resolve": ("fqdn",), "web.get": ("cidr",), "http.fingerprint": ("cidr",)}
FP = "http.fingerprint"
TWO = ("network.scan", "network.recon")
PAIR = ("web.get", FP)
WORKER_PAIR = "5fe11f8cd39c1be65c0489df4a4ebcf26c6b55a4ede106ecf9ce67a429be6b92"
SUPERVISOR_PAIR = "68257959610b9ba969d1729c96614aae504e8042916c60066115356da7f92392"
WORKER_ALL = "e29be7c788791610c3e39bffcb33a6a226ee82a3deaaa7fb66067b0407de0d4f"
SUPERVISOR_ALL = "621804ed29b2fc88f32d1aea8b5e34e57fdc7db8bb3842a98aac663b04e96a93"
MODELS_ID = "HTTP-aaaaaaaaaaaa"
#
# | id  | input                                             | expected                             |
# |-----|---------------------------------------------------|--------------------------------------|
# | S1  | the constants and every default                   | as in Rules; off (THE LOCK of the    |
# |     |                                                   | whole optional set, from T3 on)      |
# | S2  | role digests off, dns, web, dns and web           | the four pairs of T2's block         |
# | S3  | role digests web and fingerprint; all three       | WORKER_PAIR.., WORKER_ALL..          |
# | S4  | http.fingerprint alone; beside dns only           | run_harness 10 before the lock,      |
# |     |                                                   | NOT_REGISTERED, ValueError           |
# | S5  | beside web.get; all three                         | no problem                           |
# | S6  | the header; the reading with and without web.get  | the names; the actions / ReadingError|
# | T1  | rows cidr, ip, fqdn, url with it                  | offered on the cidr alone, with      |
# |     |                                                   | web_ports                            |
# | T2  | for fqdn, cidr, url, no type: task and proposal   | target_type_not_allowed, counted     |
# | T3  | when nothing, dns or web.get alone is on          | action_not_in_allowlist              |
# | Q1  | a reply's port: each of T2's BAD_PORTS            | WorkerRefusal                        |
# | Q2  | a reply's path: each of T2's BAD_PATHS            | WorkerRefusal                        |
# | Q3  | a proposal past the Worker: the same, or no path  | not_run, port_/path_not_allowed      |
# | Q4  | a reply with a source_evidence_id                 | not in the proposal; no such field   |
# |     |                                                   | in the schema                        |
# | R1  | two answers of one URL                            | the newer                            |
# | R2  | only another path's, another port's, another      | None                                 |
# |     | host's answer                                     |                                      |
# | R3  | an answer that failed / was truncated / is marked | None; with an older good one, that   |
# |     | as the proxy's in the view of a succeeded run     | one                                  |
# | R4  | only another engagement's answer                  | None; there, its own                 |
# | R5  | web.get, then the fingerprint of it               | the web.get's evidence               |
# | W1  | work: a proposal with no id / with MODELS_ID      | the id found, "propose"              |
# | W2  | the same with nothing to read                     | no id, not_run, counted              |
# |     |                                                   | source_evidence_not_found once       |
# | W3  | propose with MODELS_ID after work; with no work   | work's id / ValueError / ValueError, |
# |     | before it; turned off                             | nothing proposed                     |
# | W4  | the propose_action call; a DockerSandbox          | T2's base arguments; whatweb's image |
# | D1  | a source whose raw artifact was changed           | chosen; refused by dispatch, nothing |
# |     |                                                   | run, stage source_evidence_refused   |
# | D2  | a 502 the proxy wrote before R47: succeeded, no   | chosen; refused by dispatch by the   |
# |     | mark                                              | proxy's own Server header            |
# | D3  | the harness hands on an id that failed, was       | dispatch refuses each, nothing run   |
# |     | truncated, is another URL's or engagement's       |                                      |
# | L1  | a web.get and a fingerprint of one path           | the same port and path_ref, told     |
# |     |                                                   | apart by action; the path once       |
# | L2  | the fingerprint of D2 in the ledger               | not_executed:source_evidence_refused;|
# |     |                                                   | the code is dispatch's               |
# | X1  | the real thing: "/" fetched, read, fetched again  | two GETs; two whatweb runs with no   |
# |     | with another answer, read again                   | network, of the first and the second |
# |     |                                                   | evidence, with each one's version; no|
# |     |                                                   | proxy left                           |
# | X2  | a run (stand-in) whose first task is a            | not_run, no proposal; then executed  |
# |     | fingerprint, then web.get, then a fingerprint     | twice                                |
#
# Mutations are in scripts/mutations_tools3.py (commit B); item 279 lists them with the cells that
# must turn red.
# ===================================== END PREREGISTERED =====================================

SCOPE, IP, PORT, TOOL_NET = t2.SCOPE, t2.IP, t2.PORT, t2.TOOL_NET


# -- what the change adds: asked for first by every cell ------------------------------------------

def _new():
    """What T3 adds: before the change, an ImportError here."""
    return importlib.import_module("harness.source_evidence")


def _on(names=PAIR, **changed):
    _new()
    if "dns.resolve" in names:
        changed = {"dns_server": t2.SERVER, "dns_network_allowlist": (t2.DNS_NET,), **changed}
    if "web.get" in names:
        return t2._on(names=names, **changed)
    return t2._optional().OptionalActions(names=names, **changed)


class _Answers(t2._Stand):
    """T2's stand-in with the answer of its own: whatweb's constant when no network is joined."""

    def __init__(self, stdout=t2.BODY, *, exit_code=0, truncated=False) -> None:
        super().__init__()
        self.stdout, self.exit_code, self.truncated = stdout, exit_code, truncated

    def run(self, **kwargs):
        from tool_gateway.sandbox import SandboxResult
        self.calls.append("run")
        self.runs.append(kwargs)
        if kwargs.get("no_network"):
            return SandboxResult(0, MEASURED, "", False, 0.1, (), "stand-in")
        return SandboxResult(self.exit_code, self.stdout, "", False, 0.1, (TOOL_NET,), "stand-in",
                             stdout_truncated=self.truncated)


def _policy():
    from control_plane.policy.merge import ALLOW, PolicyLayer, merge_policy
    return merge_policy(
        PolicyLayer(name="baseline_global", data_deny=frozenset({"PII"}),
                    actions={"web.get": ALLOW, FP: ALLOW}),
        PolicyLayer(name="emergency_overlay"), PolicyLayer(name="customer"),
        PolicyLayer(name="engagement"))


OTHER_IP = "10.98.61.11"


class World:
    """One engagement whose scope object allows web.get and http.fingerprint."""

    def __init__(self, engagement_id) -> None:
        self.eid, self.scope_id = engagement_id, f"SCOPE-TOOLS3-{uuid.uuid4().hex[:8]}"
        manager = EngagementManager(engagement_id)
        manager.scope(scope_object_id=self.scope_id, type="cidr", value=SCOPE,
                      allowed_actions=["web.get", FP])
        for value in (IP, OTHER_IP):
            t2._classify(manager, value)

    def proposal(self, action=FP, *, path="/", port=PORT, ip=IP, **extra):
        from agents.base_agent import ProposedAction
        from tests.task_support import attach_task
        return attach_task(self.eid, ProposedAction(
            action=action, target={"logical_identity": {"type": "ip", "value": ip}, "port": port,
                                   "path": path, **extra},
            authorization={"source": "engagement_scope", "scope_object_id": self.scope_id},
            discovery={"source": "explicit_scope"}))

    def fetched(self, stdout=t2.BODY, *, fresh=False, exit_code=0, truncated=False, **where) -> str:
        """A web.get's evidence. It is no dedup answer for the next one, unless ``fresh``."""
        from control_plane.api.function_api import propose_action
        outcome = propose_action(
            engagement_id=self.eid, proposal=self.proposal("web.get", **where),
            reviewer=t2._reviewer(), policy=_policy(), agent_id="worker-1",
            sandbox=_Answers(stdout, exit_code=exit_code, truncated=truncated),
            egress_proxy=t2._networks())
        assert outcome.evidence_id, outcome
        if not fresh:
            _stale(self.eid)
        return outcome.evidence_id

    def source(self, *, path="/", port=PORT, ip=IP):
        return _new().source_of(self.eid, {"logical_identity": {"type": "ip", "value": ip},
                                           "port": port, "path": path})

    def adapter(self, proposal, optional=None, sandbox=None):
        """The loop's adapter whose Worker answers with ``proposal``, for ``proposal``'s task."""
        from harness.loop_adapter import LoopAdapter
        worker = SimpleNamespace(agent_id="worker-1", calls=[], propose=lambda **kwargs: proposal)
        made = LoopAdapter(
            enrolment=SimpleNamespace(enrolled=lambda: (self.eid,)), supervisor=t2._supervisor(),
            worker=worker, reviewer=t2._reviewer(), sandbox=sandbox or _Answers(), objective="o",
            window_limit=25, optional_actions=optional or _on())
        made._tasks[proposal.task_id] = object()
        return made

    def work(self, adapter, proposal):
        from harness.loop_adapter import LoopSnapshot
        from harness.worker_step import decide_after_work
        snapshot = LoopSnapshot(self.eid, SimpleNamespace(observations_for_task=lambda: ()), ())
        result = adapter.work(self.eid, proposal.task_id, snapshot)
        return result, decide_after_work(result, adapter.refusals)

    def through(self, *, sandbox=None, **where):
        """An http.fingerprint through work and propose: the outcome, the sandbox, the id chosen."""
        proposal, sandbox = self.proposal(**where), sandbox or _Answers()
        adapter = self.adapter(proposal, sandbox=sandbox)
        result, step = self.work(adapter, proposal)
        assert step == "propose", adapter.refusals.entries()
        outcome = adapter.propose(self.eid, proposal.task_id, result.proposal, _policy(),
                                  f"tools3:{proposal.task_id}")
        return outcome, sandbox, result.proposal.target["source_evidence_id"]

    def rows(self, sql, **params):
        return t2._rows(self.eid, sql, **params)

    def refused(self, outcome, sandbox, words):
        """Dispatch refused the source: the audit says why, and nothing was run."""
        assert (outcome.decision, outcome.failure, outcome.run_id) == (
            "ALLOW", "source_evidence_refused", None), outcome
        assert sandbox.runs == []
        (row,) = t2._audit(self.eid, "tool_run.refused")
        assert list(row["reasons"]) == ["source_evidence_refused"]
        assert words in row["payload"]["error"], row
        (stage,) = self.rows("SELECT pipeline_stage, stage_detail FROM action_proposals "
                             "WHERE action = :a", a=FP)
        assert (stage["pipeline_stage"], stage["stage_detail"]) == (
            "closed", "source_evidence_refused")


def _stale(eid) -> None:
    from sqlalchemy import text

    from tests.helpers import committing_scope
    with committing_scope(eid) as conn:
        conn.execute(text("UPDATE tool_runs SET fresh_until = now() - interval '1 second' "
                          "WHERE fresh_until IS NOT NULL"))


@pytest.fixture
def lab(engagement_id):
    _new()
    return World(engagement_id)


# -- S: the switch --------------------------------------------------------------------------------

def test_S1_the_sets_are_closed_and_every_default_is_off():
    _new()
    from harness import action_allowlist as allowlist
    from harness import optional_actions as optional
    from scripts import run_shadow
    assert allowlist.ALLOWED_ACTIONS == TWO == allowlist.offered_actions()
    assert allowlist.OPTIONAL_ACTIONS == NAMES
    assert dict(allowlist.OPTIONAL_TARGET_TYPES) == TYPES
    assert dict(allowlist.OPTIONAL_SCOPE_TYPES) == SCOPES
    assert allowlist.REASON_CODES[7:] == ("source_evidence_not_found",)
    assert optional.OFF.names == () and not optional.OFF.http_fingerprint
    # the seventh laboratory shadow's registration (plan item 314); restored when it is emptied
    assert run_shadow.REGISTERED_OPTIONAL_ACTIONS == NAMES
    assert run_shadow.registered().optional_actions == optional.OptionalActions(
        ("dns.resolve", "web.get", "http.fingerprint"), "10.92.0.3", ("10.92.0.0/29",), (8080,),
        "10.92.0.8/29", "10.82.0.0/24")


def test_S2_without_it_nothing_a_model_is_given_changes():
    _new()
    # T2's pairs with an action on are superseded by plan item 287's table (D69-DISCLOSE)
    from tests.test_d69_disclose import ON
    assert t2._digests(()) == (t2.WORKER_OFF, t2.SUPERVISOR_OFF, t2.REVIEWER)
    for names in (("dns.resolve",), ("web.get",), ("dns.resolve", "web.get")):
        assert t2._digests(names) == (*ON[names], t2.REVIEWER), names


def test_S3_the_digests_with_it_are_the_registered_ones():
    _new()
    # the block's WORKER_PAIR, SUPERVISOR_PAIR, WORKER_ALL and SUPERVISOR_ALL are superseded by plan
    # item 287's table (D69-DISCLOSE)
    from tests.test_d69_disclose import ON
    for names in (PAIR, NAMES):
        assert t2._digests(names) == (*ON[names], t2.REVIEWER), names


@pytest.mark.parametrize("names", [(FP,), ("dns.resolve", FP)], ids=["alone", "dns"])
def test_S4_without_web_get_it_does_not_start(names, capsys):
    optional = _on(names)
    from scripts import run_harness, run_shadow
    from tests.test_shadow_runner_record import _registration
    code = run_harness.main(t2.ARGV, roles=None, lock=t2._NoLock(), register=lambda *a: None,
                            optional_actions=optional)
    shown = capsys.readouterr().err
    assert code == 10 and "refused: optional actions" in shown and "needs web.get" in shown
    registration = dataclasses.replace(_registration(), optional_actions=optional)
    assert any(what == run_shadow.NOT_REGISTERED and "needs web.get" in why
               for what, why in run_shadow.registration_problems(registration))
    with pytest.raises(ValueError, match="needs web.get"):
        t2._adapter(optional)


def test_S5_beside_web_get_it_is_accepted():
    from harness.optional_actions import problems
    for names in (PAIR, NAMES):
        assert problems(_on(names)) == []
        t2._adapter(_on(names))


def test_S6_the_header_and_the_reading_have_its_name():
    optional = _on()
    from scripts import run_shadow
    from scripts.shadow_lab import shadow_reading as reading
    header = {"line": "header", **run_shadow.optional_header(optional)}
    assert header["optional_actions"] == list(PAIR) and header["web_get"]["ports"] == [PORT]
    assert reading.actions_of([SimpleNamespace(file="r", lines=(header,))]) == (*TWO, *PAIR)
    alone = {"line": "header", "optional_actions": [FP]}
    with pytest.raises(reading.ReadingError, match="without web.get"):
        reading.actions_of([SimpleNamespace(file="r", lines=(alone,))])


# -- T: the types ---------------------------------------------------------------------------------

def test_T1_it_is_offered_on_a_cidr_scope_object_only():
    _new()
    from harness.action_allowlist import candidates_from_scope_objects
    rows = [t2._row(kind, value, FP, "network.scan") for kind, value in
            (("cidr", SCOPE), ("ip", IP), ("fqdn", "app.example.com"),
             ("url", "http://app.example.com/"))]
    found = candidates_from_scope_objects(rows, optional=PAIR, web_ports=(PORT,))
    assert {c.type: (c.allowed_actions, c.web_ports) for c in found} == {
        "cidr": ((FP, "network.scan"), (PORT,)), "ip": (("network.scan",), ()),
        "fqdn": (("network.scan",), ()), "url": (("network.scan",), ())}


@pytest.mark.parametrize("kind,value", [
    ("fqdn", "app.example.com"), ("cidr", SCOPE), ("url", f"http://{IP}/"), (None, None),
], ids=["fqdn", "cidr", "url", "none"])
def test_T2_a_target_that_is_not_an_ip_is_refused_and_counted(kind, value):
    _new()
    from harness import action_allowlist as allowlist
    counter = t2._counter(PAIR)
    check = allowlist.check_target_type(
        FP, {"logical_identity": {"type": kind, "value": value}}, side=allowlist.SIDE_TASK,
        counter=counter)
    assert check.allowed is False
    assert counter.entries() == (("task", "target_type_not_allowed"),)
    proposal = t2._proposal(kind, value, action=FP, port=PORT, path="/",
                            source_evidence_id=MODELS_ID)
    assert t2._after_work(proposal, PAIR) == (
        "not_run", (("proposal", "target_type_not_allowed"),))


@pytest.mark.parametrize("optional", [(), ("dns.resolve",), ("web.get",)],
                         ids=["none", "dns", "web"])
def test_T3_turned_off_the_action_is_not_in_the_allowlist(optional):
    _new()
    proposal = t2._proposal(action=FP, port=PORT, path="/", source_evidence_id=MODELS_ID)
    assert t2._after_work(proposal, optional) == (
        "not_run", (("proposal", "action_not_in_allowlist"),))


# -- Q: the port and the path, web.get's rules ----------------------------------------------------

def _to_proposal(**asked):
    from agents.llm.worker_base import ScopeCandidate
    _new()
    candidate = ScopeCandidate(scope_object_id="S", type="cidr", value=SCOPE,
                               allowed_actions=PAIR, web_ports=(PORT,))
    asked = {key: value for key, value in asked.items() if value is not t2.ABSENT}
    return t2._worker()._to_proposal(t2._payload(action=FP, **asked), candidates=(candidate,),
                                     task_id="TASK-1")


@pytest.mark.parametrize("case", t2.BAD_PORTS)
def test_Q1_a_reply_with_another_port_is_refused(case):
    from agents.llm.worker_base import WorkerRefusal
    with pytest.raises(WorkerRefusal, match="port"):
        _to_proposal(port=t2.BAD_PORTS[case], path="/")


@pytest.mark.parametrize("case", t2.BAD_PATHS)
def test_Q2_a_reply_with_a_path_outside_the_rule_is_refused(case):
    from agents.llm.worker_base import WorkerRefusal
    with pytest.raises(WorkerRefusal, match="path"):
        _to_proposal(port=PORT, path=t2.BAD_PATHS[case])


@pytest.mark.parametrize("field,case", [
    *(("port", case) for case in t2.BAD_PORTS), *(("path", case) for case in t2.BAD_PATHS),
    ("path", "absent")])
def test_Q3_a_proposal_past_the_worker_is_held_to_the_same(field, case):
    _new()
    bad = {"port": t2.BAD_PORTS, "path": {**t2.BAD_PATHS, "absent": t2.ABSENT}}[field][case]
    asked = {"port": PORT, "path": "/", "source_evidence_id": MODELS_ID, field: bad}
    proposal = t2._proposal(
        action=FP, **{key: value for key, value in asked.items() if value is not t2.ABSENT})
    assert t2._after_work(proposal, PAIR) == ("not_run", (("proposal", f"{field}_not_allowed"),))


def test_Q4_a_reply_cannot_name_the_evidence():
    proposal = _to_proposal(port=PORT, path="/a", source_evidence_id=MODELS_ID)
    assert (proposal.target["port"], proposal.target["path"]) == (PORT, "/a")
    assert MODELS_ID not in json.dumps(dict(proposal.target))
    from agents.llm.worker_base import proposal_schema
    schema = proposal_schema(scope_object_ids=("S",), actions=(*TWO, *NAMES))
    assert not [name for name in schema["properties"] if "evidence" in name or "source" in name]
    assert schema["additionalProperties"] is False


# -- R: which evidence is found -------------------------------------------------------------------

def test_R1_the_newer_of_two_answers_of_one_url(lab):
    first = lab.fetched()
    assert lab.source() == first
    second = lab.fetched("HTTP/1.1 200 OK\r\nServer: other\r\n\r\nanother\n")
    assert second != first and lab.source() == second


@pytest.mark.parametrize("where", [{"path": "/a"}, {"port": 80}, {"ip": OTHER_IP}],
                         ids=["path", "port", "host"])
def test_R2_an_answer_of_another_url_is_not_it(lab, where):
    found = lab.fetched(**where)
    assert lab.source() is None
    assert lab.source(**where) == found


@pytest.mark.parametrize("case", ["failed", "truncated", "marked"])
def test_R3_an_answer_that_may_not_be_read_is_not_it(lab, monkeypatch, case):
    from tool_gateway.adapters import http_get

    def bad():
        with monkeypatch.context() as patched:
            if case == "marked":        # the run succeeded all the same: only the view says it
                real = http_get.derive_view
                patched.setattr(http_get, "derive_view", lambda out, err: {
                    **real(out, err), "egress_proxy_answer": "egress_proxy_upstream_error"})
            made = lab.fetched(exit_code=22 if case == "failed" else 0,
                               truncated=case == "truncated")
        (row,) = lab.rows("SELECT r.status, e.derived_view FROM evidence e JOIN tool_runs r "
                          "ON r.run_id = e.run_id WHERE e.evidence_id = :v", v=made)
        assert (row["status"] == "failed") is (case == "failed")
        assert ("egress_proxy_answer" in row["derived_view"]) is (case == "marked")

    bad()
    assert lab.source() is None
    good = lab.fetched()
    bad()
    assert lab.source() == good


def test_R4_another_engagements_answer_is_not_it(lab, engagement_factory):
    other_id, _ = engagement_factory()
    other = World(other_id)
    found = other.fetched()
    assert lab.source() is None and other.source() == found


def test_R5_what_a_fingerprint_wrote_is_not_an_answer(lab):
    fetched = lab.fetched()
    outcome, sandbox, chosen = lab.through()
    assert outcome.evidence_id and len(sandbox.runs) == 1 and chosen == fetched
    assert outcome.evidence_id != fetched and lab.source() == fetched


# -- W: the adapter -------------------------------------------------------------------------------

@pytest.mark.parametrize("carried", [{}, {"source_evidence_id": MODELS_ID}],
                         ids=["none", "models"])
def test_W1_the_evidence_is_the_one_the_harness_found(lab, carried):
    found, proposal = lab.fetched(), lab.proposal(**carried)
    result, step = lab.work(lab.adapter(proposal), proposal)
    assert step == "propose" and result.proposal.target["source_evidence_id"] == found
    assert {**result.proposal.target, "source_evidence_id": None} == {
        **proposal.target, "source_evidence_id": None}


@pytest.mark.parametrize("carried", [{}, {"source_evidence_id": MODELS_ID}],
                         ids=["none", "models"])
def test_W2_with_nothing_to_read_nothing_is_proposed(lab, carried):
    lab.fetched(path="/elsewhere")
    proposal = lab.proposal(**carried)
    adapter = lab.adapter(proposal)
    result, step = lab.work(adapter, proposal)
    assert step == "not_run" and "source_evidence_id" not in result.proposal.target
    assert adapter.refusals.entries() == (("proposal", "source_evidence_not_found"),)


@pytest.mark.parametrize("case", ["after_work", "no_work", "off"])
def test_W3_propose_uses_what_work_found_and_no_other(lab, monkeypatch, case):
    found, proposal = lab.fetched(), lab.proposal(source_evidence_id=MODELS_ID)
    seen = t2._captured(monkeypatch)
    adapter = lab.adapter(proposal, _on(("web.get",)) if case == "off" else _on())
    if case != "no_work":
        lab.work(adapter, proposal)
    if case == "after_work":
        adapter.propose(lab.eid, proposal.task_id, proposal, object(), "key")
        (call,) = seen
        assert call["proposal"].target["source_evidence_id"] == found
        return
    words = "not turned on" if case == "off" else "no evidence was found"
    with pytest.raises(ValueError, match=words):
        adapter.propose(lab.eid, proposal.task_id, proposal, object(), "key")
    assert seen == []


def test_W4_it_goes_with_no_proxy_and_in_whatwebs_image(lab, monkeypatch):
    from tool_gateway.adapters import whatweb
    from tool_gateway.sandbox import DockerSandbox
    lab.fetched()
    proposal, box, seen = lab.proposal(), DockerSandbox(), t2._captured(monkeypatch)
    adapter = lab.adapter(proposal, sandbox=box)
    result, _ = lab.work(adapter, proposal)
    adapter.propose(lab.eid, proposal.task_id, result.proposal, object(), "key")
    (call,) = seen
    assert set(call) == t2.BASE_ARGUMENTS
    assert call["sandbox"].image == whatweb.IMAGE != box.image


# -- D: dispatch asks again -----------------------------------------------------------------------

def test_D1_an_artifact_changed_since_is_refused_by_dispatch(lab):
    fetched = lab.fetched()
    (row,) = lab.rows("SELECT raw_artifact_path FROM evidence WHERE evidence_id = :v", v=fetched)
    path = Path(row["raw_artifact_path"])
    path.write_bytes(path.read_bytes().replace(b"hello", b"HELLO"))
    outcome, sandbox, chosen = lab.through()
    assert chosen == fetched
    lab.refused(outcome, sandbox, "sha256")


#: What the proxy answered for a target that does not listen, before R47 (plan item 276).
OLD_502 = ("HTTP/1.1 502 Bad Gateway\r\nServer: cyberorch-egress-proxy/1 Python/3.13.18\r\n"
           "Date: Wed, 23 Dec 2026 08:07:51 GMT\r\nContent-Type: application/json\r\n"
           "Content-Length: 52\r\n\r\n"
           '{"upstream_error": "[Errno 111] Connection refused"}')


def test_D2_a_502_the_proxy_wrote_before_r47_is_refused_by_dispatch(lab):
    fetched = lab.fetched(OLD_502)
    (row,) = lab.rows("SELECT r.status, e.derived_view FROM evidence e JOIN tool_runs r "
                      "ON r.run_id = e.run_id WHERE e.evidence_id = :v", v=fetched)
    assert (row["status"], row["derived_view"]["status_code"]) == ("succeeded", 502)
    assert "egress_proxy_answer" not in row["derived_view"]
    outcome, sandbox, chosen = lab.through()
    assert chosen == fetched            # nothing the harness looks at tells it from the target's
    lab.refused(outcome, sandbox, "the egress proxy's own Server header")


@pytest.mark.parametrize("case,words", [
    ("failed", "'failed', not succeeded"), ("truncated", "truncated"),
    ("url", "fetched another URL"), ("engagement", "no evidence of a run with this id"),
])
def test_D3_dispatch_does_not_rely_on_the_harnesss_choice(lab, engagement_factory, monkeypatch,
                                                          case, words):
    if case == "engagement":
        wrong = World(engagement_factory()[0]).fetched()
    else:
        wrong = lab.fetched(**{"failed": {"exit_code": 22}, "truncated": {"truncated": True},
                               "url": {"path": "/elsewhere"}}[case])
    monkeypatch.setattr("harness.loop_adapter.source_of", lambda *args: wrong)
    outcome, sandbox, chosen = lab.through()
    assert chosen == wrong
    lab.refused(outcome, sandbox, words)


# -- L: the ledger --------------------------------------------------------------------------------

def test_L1_a_fingerprint_is_told_from_the_web_get_of_the_same_path(engagement_id):
    _new()
    ledger = t2.Ledger(engagement_id)
    ledger.add(port=PORT, path="/first-page")
    ledger.add(action=FP, port=PORT, path="/first-page", source_evidence_id=MODELS_ID)
    ledger.add(action=FP, port=PORT, path="/second-page", source_evidence_id=MODELS_ID)
    found = ledger.read()
    assert [(d.action, d.port, d.path_ref) for d in found.decisions] == [
        ("web.get", PORT, "p1"), (FP, PORT, "p1"), (FP, PORT, "p2")]
    prompt = ledger.prompt()
    trusted, rest = t2._split(prompt)
    assert "-page" not in trusted and rest.count("/first-page") == 1
    decided = t2._header(prompt)["policy_decisions_so_far"]
    assert [(row["action"], row["path_ref"]) for row in decided] == [
        ("web.get", "p1"), (FP, "p1"), (FP, "p2")]
    assert MODELS_ID not in prompt


def test_L2_a_source_dispatch_refused_is_said_so(engagement_id):
    _new()
    from control_plane.orchestrator.dispatch import SOURCE_REFUSED
    ledger = t2.Ledger(engagement_id)
    ledger.add(action=FP, summary="not_executed", detail=SOURCE_REFUSED, port=PORT, path="/")
    (task,) = ledger.read().tasks
    assert task.result_summary == "not_executed:source_evidence_refused"


# -- X: a run of the harness ----------------------------------------------------------------------

def _worker():
    from agents.llm.worker_base import BaseWorker, WorkerCall

    class Worker(BaseWorker):
        agent_id, model = "tools3-worker", "scripted-worker"

        def propose(self, *, task, candidates, observations=(), task_id=None):
            proposal = self._to_proposal(
                t2._payload(task.scope_object_id, action=task.action, port=PORT, path="/",
                            source_evidence_id=MODELS_ID),
                candidates=candidates, task_id=task_id, observations=observations)
            self.calls.append(WorkerCall(latency_seconds=0.0, input_tokens=5, output_tokens=3,
                                         model=self.model))
            return proposal

    return Worker()


def _run(plans, sandbox):
    """A run whose Supervisor plans ``plans``, one a round; what was fetched is stale by the next
    plan, so that the same request is made again."""
    from control_plane.policy.layers import publish_policy_layer
    from control_plane.state.db import engagement_scope
    from harness.lock import HarnessLock
    from operator_console.simulation import Roles
    from scripts import run_harness
    ensure_test_baseline()
    eid = f"ENG-TEST-{uuid.uuid4().hex[:12]}"
    make_engagement(eid)
    World(eid)
    with engagement_scope(eid) as conn:
        publish_policy_layer(conn, engagement_id=eid, layer="engagement", version=1,
                             document={"actions": {"web.get": "ALLOW", FP: "ALLOW"}},
                             actor="tools3", scoped_to_engagement=True)
    supervisor, err = t2._supervisor([(plan,) for plan in plans]), io.StringIO()
    real = supervisor.plan

    def plan(**kwargs):
        _stale(eid)
        return real(**kwargs)

    supervisor.plan = plan
    with enrolled(eid), contextlib.redirect_stderr(err), contextlib.redirect_stdout(io.StringIO()):
        run_harness.main(
            t2.ARGV, roles=Roles(supervisor, _worker(), t2._reviewer(), sandbox),
            lock=HarnessLock(), register=lambda *a: None, supervisor_task_ledger=True,
            optional_actions=_on())
    summaries = [row["result_summary"] for row in
                 t2._rows(eid, "SELECT result_summary FROM tasks ORDER BY created_at")]
    return SimpleNamespace(eid=eid, summaries=summaries, stderr=err.getvalue(),
                           supervisor=supervisor)


#: An origin whose every answer has another Server header.
ORIGIN = '''
import http.server
class H(http.server.BaseHTTPRequestHandler):
    asked = 0
    def version_string(self):
        return "SimpleHTTP/0.6 Python/3.11.%d" % H.asked
    def do_GET(self):
        H.asked += 1
        self.send_response(200); self.send_header("Content-Type", "text/html"); self.end_headers()
        self.wfile.write(b"<p>answer %d</p>" % H.asked)
print("Serving", flush=True)
http.server.HTTPServer(("0.0.0.0", 8080), H).serve_forever()
'''


@pytest.fixture
def origin():
    box, name = t2._box(), f"cyberorch-tools3-origin-{uuid.uuid4().hex[:8]}"
    try:
        network = box.ensure_network([SCOPE])
        t2._docker("run", "-d", "--name", name, "--network", network.name, "--ip", IP,
                   "cyberorch/web-target:local", "/usr/bin/python3", "-I", "-S", "-u", "-c",
                   ORIGIN)
        deadline = time.monotonic() + 20
        while "Serving" not in t2._log(name):
            assert time.monotonic() < deadline, t2._log(name)
            time.sleep(0.2)
        yield name
    finally:
        t2._docker("rm", "-f", name, check=False)
        t2._sweep(box)


def test_X1_each_fingerprint_reads_the_newest_answer_and_asks_no_one(db_available, origin,
                                                                     monkeypatch):
    _new()
    from tool_gateway.sandbox import DockerSandbox
    real, seen = DockerSandbox.run, []

    def run(self, **kwargs):
        seen.append(kwargs)
        return real(self, **kwargs)

    monkeypatch.setattr(DockerSandbox, "run", run)
    done = _run(["web.get", FP, "web.get", FP], t2._box())
    assert done.summaries == ["executed"] * 4, done.stderr[-600:]
    asked = [line for line in t2._log(origin).splitlines() if '"GET ' in line]
    assert len(asked) == 2
    assert [bool(kwargs.get("no_network")) for kwargs in seen] == [False, True, False, True]
    for kwargs in (seen[1], seen[3]):
        assert "--proxy" not in kwargs["command"] and "proxy_url" not in kwargs
    fetched = t2._rows(done.eid, "SELECT e.evidence_id FROM evidence e JOIN tool_runs r ON "
                                 "r.run_id = e.run_id WHERE r.tool = 'curl' ORDER BY r.started_at")
    read = t2._rows(done.eid, "SELECT r.execution_context, e.derived_view FROM evidence e JOIN "
                              "tool_runs r ON r.run_id = e.run_id WHERE r.tool = 'whatweb' "
                              "ORDER BY r.started_at")
    assert [row["execution_context"]["source_evidence_id"] for row in read] == [
        row["evidence_id"] for row in fetched]
    versions = [{p["name"]: p.get("version") for p in row["derived_view"]["plugins"]}["Python"]
                for row in read]
    assert versions == [["3.11.1"], ["3.11.2"]]
    assert t2._docker("ps", "-aq", "--filter", "label=cyberorch.egress_proxy").stdout == ""


def test_X2_a_fingerprint_with_nothing_to_read_is_not_run(db_available):
    _new()
    sandbox = _Answers()
    done = _run([FP, "web.get", FP], sandbox)
    assert done.summaries == ["not_run", "executed", "executed"], done.stderr[-600:]
    proposed = t2._rows(done.eid, "SELECT action FROM action_proposals ORDER BY created_at")
    assert [row["action"] for row in proposed] == ["web.get", FP]
    assert [bool(kwargs.get("no_network")) for kwargs in sandbox.runs] == [False, True]
