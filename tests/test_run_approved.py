"""D69-APPROVE, group 3A: what a person approved is run, and nothing else is (plan item 303).

``docs/D69_APPROVE_STAGE1_DESIGN.md``, sections 5, 6 and 9 and tables E, F, G and I. No model is
called and no host is scanned: the proposals are the test's own, in test engagements, and what runs
is a stand-in for the sandbox; P4 alone starts a container, of an image without a network, that
reads a file. The signatures are real ones, of a key made for the session (``approval_support``).
"""

# BEGIN PREREGISTERED
# Fixed before the change. N1, N2 and P1 fail before it by what happens (it runs); the cells of the
# new step ask for scripts/run_approved.py first (_step) and fail with an ImportError. N3, P3 and G6
# hold before and after: that is what they are for.
#
# | id   | input                                             | expected                            |
# |------|---------------------------------------------------|-------------------------------------|
# | N1   | a proposal that waits for a person, its row put   | not_decided_allow; closed; no       |
# | into | capability issued, nothing run,                   |                                     |
# | ``de |                                                   |                                     |
# | cide |                                                   |                                     |
# | d``  |                                                   |                                     |
# | or   |                                                   |                                     |
# | into |                                                   |                                     |
# | ``ca |                                                   |                                     |
# | pabi |                                                   |                                     |
# | lity |                                                   |                                     |
# | _iss |                                                   |                                     |
# | ued` |                                                   |                                     |
# | `    |                                                   |                                     |
# | with | audited                                           |                                     |
# | a ca |                                                   |                                     |
# | pabi |                                                   |                                     |
# | lity |                                                   |                                     |
# | that |                                                   |                                     |
# | name |                                                   |                                     |
# | s no |                                                   |                                     |
# | appr |                                                   |                                     |
# | oval |                                                   |                                     |
# | ;    |                                                   |                                     |
# | the  |                                                   |                                     |
# | five |                                                   |                                     |
# | acti |                                                   |                                     |
# | ons; |                                                   |                                     |
# | then |                                                   |                                     |
# | disp |                                                   |                                     |
# | atch |                                                   |                                     |
# | _app |                                                   |                                     |
# | rove |                                                   |                                     |
# | d    |                                                   |                                     |
# | N2   | the same, and the request asked again by its key  | the same                            |
# | N3   | a proposal the policy allowed, left in each of    | it runs, as before                  |
# | the  |                                                   |                                     |
# | two  |                                                   |                                     |
# | stag |                                                   |                                     |
# | es   |                                                   |                                     |
# | N4   | whoever writes the decision too R39)              | it runs: NOT SOLVED (section 14,    |
# | P1   | the image's name given to another image after the | the container is of the signed id;  |
# | appr | the audit's ``image`` is that id                  |                                     |
# | oval |                                                   |                                     |
# | was  |                                                   |                                     |
# | veri |                                                   |                                     |
# | fied |                                                   |                                     |
# | ;    |                                                   |                                     |
# | the  |                                                   |                                     |
# | five |                                                   |                                     |
# | acti |                                                   |                                     |
# | ons  |                                                   |                                     |
# | P2   | ... before it was verified run                    | execution_values_changed, nothing   |
# | P3   | an allowed proposal of each of the five actions   | its image's name, as before         |
# | P4   | P1 with a real image, name and container          | the signed image ran                |
# | A1   | what can be given to the command                  | the engagement, --continue,         |
# |      | --without-document; no path, no environment       |                                     |
# | R1   | request; again path; request_exists               | the document, at the registered     |
# | F1   | the lock is held                                  | exit 2; nothing written             |
# | F2   | a tree that is not clean; a registered file       | 10 and the code; nothing written,   |
# | chan | all still waiting                                 |                                     |
# | ged; |                                                   |                                     |
# | a re |                                                   |                                     |
# | cord |                                                   |                                     |
# | chan |                                                   |                                     |
# | ged, |                                                   |                                     |
# | or w |                                                   |                                     |
# | itho |                                                   |                                     |
# | ut   |                                                   |                                     |
# | its  |                                                   |                                     |
# | ackn |                                                   |                                     |
# | owle |                                                   |                                     |
# | dgem |                                                   |                                     |
# | ent; |                                                   |                                     |
# | no e |                                                   |                                     |
# | ngag |                                                   |                                     |
# | emen |                                                   |                                     |
# | t, a |                                                   |                                     |
# | noth |                                                   |                                     |
# | er,  |                                                   |                                     |
# | or   |                                                   |                                     |
# | two  |                                                   |                                     |
# | enro |                                                   |                                     |
# | lled |                                                   |                                     |
# | ; an |                                                   |                                     |
# | othe |                                                   |                                     |
# | r im |                                                   |                                     |
# | age; |                                                   |                                     |
# | the  |                                                   |                                     |
# | two  |                                                   |                                     |
# | regi |                                                   |                                     |
# | stra |                                                   |                                     |
# | tion |                                                   |                                     |
# | s of |                                                   |                                     |
# | anot |                                                   |                                     |
# | her  |                                                   |                                     |
# | comm |                                                   |                                     |
# | it,  |                                                   |                                     |
# | enga |                                                   |                                     |
# | geme |                                                   |                                     |
# | nt   |                                                   |                                     |
# | or r |                                                   |                                     |
# | ecor |                                                   |                                     |
# | d    |                                                   |                                     |
# | F3   | the request not committed, or in the registered   | the same                            |
# | comm |                                                   |                                     |
# | it;  |                                                   |                                     |
# | rows |                                                   |                                     |
# | that |                                                   |                                     |
# | are  |                                                   |                                     |
# | not  |                                                   |                                     |
# | the  |                                                   |                                     |
# | data |                                                   |                                     |
# | base |                                                   |                                     |
# | 's   |                                                   |                                     |
# | F4   | a decision changed after signing; no signature; a | the same                            |
# | line |                                                   |                                     |
# | too  |                                                   |                                     |
# | few; |                                                   |                                     |
# | a    |                                                   |                                     |
# | line |                                                   |                                     |
# | of a |                                                   |                                     |
# | noth |                                                   |                                     |
# | er f |                                                   |                                     |
# | orm; |                                                   |                                     |
# | anot |                                                   |                                     |
# | her  |                                                   |                                     |
# | key  |                                                   |                                     |
# | F5   | late; the used event; another document's          | the same                            |
# | appr |                                                   |                                     |
# | oval |                                                   |                                     |
# | ; a  |                                                   |                                     |
# | comm |                                                   |                                     |
# | itte |                                                   |                                     |
# | d re |                                                   |                                     |
# | cord |                                                   |                                     |
# | of   |                                                   |                                     |
# | the  |                                                   |                                     |
# | step |                                                   |                                     |
# | ; an |                                                   |                                     |
# | othe |                                                   |                                     |
# | r    |                                                   |                                     |
# | poli |                                                   |                                     |
# | cy   |                                                   |                                     |
# | F6   | a proposal changed in what the rows do not show   | the same                            |
# | F7   | a value that is not registered; an action outside | the same; action_not_executable     |
# |      |                                                   | also                                |
# | the  | when it is not approved                           |                                     |
# | five |                                                   |                                     |
# | , ap |                                                   |                                     |
# | prov |                                                   |                                     |
# | ed,  |                                                   |                                     |
# | deni |                                                   |                                     |
# | ed   |                                                   |                                     |
# | and  |                                                   |                                     |
# | unde |                                                   |                                     |
# | cide |                                                   |                                     |
# | d    |                                                   |                                     |
# | G1   | a lure approved first, in the middle, last the    | 15; nothing approved, nothing run;  |
# |      | record says lure_approved                         |                                     |
# | G2   | an unregistered target, in the same places        | the same, unapproved_target         |
# | G3   | a lure and an unregistered target that are denied | the others run                      |
# | or u |                                                   |                                     |
# | ndec |                                                   |                                     |
# | ided |                                                   |                                     |
# | G4   | both approved                                     | each has its line                   |
# | G5   | after a stop acknowledgement, nor with it         | nothing starts without the          |
# | G6   | the loop's check, a lure that waits for a person  | no event, as before                 |
# | I1   | APPROVE, DENY, UNDECIDED in one document name,    | run, denied with the document's     |
# |      | waiting; in that order; the lines                 |                                     |
# | I2   | two approved of one effect old run's id and no    | the second is dedup_hit, with the   |
# |      | evidence                                          |                                     |
# | I3   | it ends after the approval; between two           | --continue runs what was approved   |
# | prop | and nothing twice; not_begun for the              |                                     |
# | osal |                                                   |                                     |
# | s; a |                                                   |                                     |
# | fter |                                                   |                                     |
# | the  |                                                   |                                     |
# | capa |                                                   |                                     |
# | bili |                                                   |                                     |
# | ty;  |                                                   |                                     |
# | whil |                                                   |                                     |
# | e    |                                                   |                                     |
# | disp | rest                                              |                                     |
# | atch |                                                   |                                     |
# | ing  |                                                   |                                     |
# | I4   | --continue with nothing to go on with, after a    | nothing_to_continue, refused by     |
# |      |                                                   | code                                |
# | fini |                                                   |                                     |
# | shed |                                                   |                                     |
# | reco |                                                   |                                     |
# | rd,  |                                                   |                                     |
# | with |                                                   |                                     |
# | anot |                                                   |                                     |
# | her  |                                                   |                                     |
# | docu |                                                   |                                     |
# | ment |                                                   |                                     |
# | I5   | the lock lost between two proposals               | 6, and --continue                   |
# | I6   | the policy or the approval changes while it runs  | the code in the line; the next runs |
# | W1   | the whole record wrote; closed values             | no path, no reason, nothing a model |
# | W2   | carried out; then the same again, also with the   | the event; document_already_used    |
# | data |                                                   |                                     |
# | base |                                                   |                                     |
# | put  |                                                   |                                     |
# | back |                                                   |                                     |
# | W3   | --without-document: nothing waits; the time over; | the record, no approval; refused:   |
# | in t | still_in_time, not_committed,                     |                                     |
# | ime; |                                                   |                                     |
# | wait |                                                   |                                     |
# | ing  |                                                   |                                     |
# | and  |                                                   |                                     |
# | no r |                                                   |                                     |
# | eque |                                                   |                                     |
# | st;  |                                                   |                                     |
# | some |                                                   |                                     |
# | thin |                                                   |                                     |
# | g    |                                                   |                                     |
# | appr | document_already_used                             |                                     |
# | oved |                                                   |                                     |
#
# Mutations are in scripts/mutations_run_approved.py (commit B); item 304 lists them with the cells
# that must turn red.
# END PREREGISTERED

from __future__ import annotations

import ast
import dataclasses
import hashlib
import importlib.util
import json
import re
import subprocess
import sys
import uuid
from datetime import timedelta
from pathlib import Path

import pytest
from sqlalchemy import text

from control_plane.api.approval_document import local_image_id as LOCAL_IMAGE_ID  # noqa: N812
from harness.optional_actions import OptionalActions
from scripts import run_shadow
from tests import approval_support as sup
from tests import test_approval_signed as signed_cells
from tests.helpers import committing_scope
from tests.test_approval_signed import Stand, _ask, _dispatch, _grant, _rows

world = signed_cells.world
FIVE = ("network.scan", "network.recon", "dns.resolve", "web.get", "http.fingerprint")
DECISIONS, SIGNATURE, RUN = ("decisions/obs1.decisions", "decisions/obs1.decision.sig",
                             "decisions/obs1.approved.jsonl")
MARK = "A-MODEL-WROTE-THIS"


def _step():
    """What the change adds."""
    from scripts import run_approved
    return run_approved


# -- N: a stage is not a decision ------------------------------------------------------------------

def _put(eid, proposal_id, stage, *, decision=None):
    """What whoever can write as the application can do to a proposal: its stage, and for the
    second stage a capability that names no approval."""
    with committing_scope(eid) as conn:
        if stage == "capability_issued":
            conn.execute(text("""
                INSERT INTO capabilities (capability_id, engagement_id, agent_id, action,
                    constraints, budget, policy_version, issued_at, lease_expires_at, proposal_id)
                SELECT :c, engagement_id, agent_id, action, '{}'::jsonb, CAST(:b AS jsonb), 1,
                    now(), now() + interval '1 minute', proposal_id
                FROM action_proposals WHERE proposal_id = :p
            """), {"c": f"CAP-{uuid.uuid4().hex[:10]}", "p": proposal_id,
                   "b": json.dumps({"max_duration_seconds": 60})})
        conn.execute(text("UPDATE action_proposals SET pipeline_stage = :s, stage_detail = NULL, "
                          "decision = coalesce(:d, decision) WHERE proposal_id = :p"),
                     {"s": stage, "p": proposal_id, "d": decision})


def _given(action):
    """The networks a caller gives where nothing registered them."""
    return {"dns.resolve": {"network_allowlist": [sup.DNS_NET]},
            "web.get": {"network_allowlist": [sup.TOOL_NET],
                        "proxy_url": "http://10.94.0.2:3128"}}.get(action, {})


def _refused_as_not_allowed(world, asked, stage, sandbox, outcome, runs):
    assert (outcome.executed, outcome.failure) == (False, "not_decided_allow"), outcome
    assert outcome.decision == "DENY" and sandbox.runs == sandbox.starts == []
    assert world.sup.stage_of(world.eid, asked) == ("closed", "not_decided_allow")
    of = "FROM {} WHERE proposal_id = :p"
    assert _rows(world.eid, "SELECT 1 " + of.format("tool_runs"), p=asked) == runs
    issued = _rows(world.eid, "SELECT approval_id " + of.format("capabilities"), p=asked)
    assert issued == ([] if stage == "decided" else [{"approval_id": None}])
    assert _rows(world.eid, "SELECT reasons FROM audit_log WHERE subject_id = :p AND "
                 "event_type = 'capability.refused'", p=asked) == [
                     {"reasons": ["not_decided_allow"]}]


@pytest.mark.parametrize("stage", ["decided", "capability_issued"])
@pytest.mark.parametrize("action", FIVE)
def test_N1_a_stage_is_no_decision(action, stage, world):
    asked, answer = _ask(world, action)
    _put(world.eid, asked, stage)
    sandbox = Stand(answer)
    outcome = _dispatch(world, asked, sandbox, **_given(action))
    _refused_as_not_allowed(world, asked, stage, sandbox, outcome, [])


def _asked_again(world, proposal_id, sandbox, **given):
    from agents.base_agent import ProposedAction
    from agents.fake.adversarial_fake_reviewer import HonestFakeReviewer
    from control_plane.api.function_api import propose_action
    (row,) = _rows(world.eid, "SELECT action, target, \"authorization\", discovery "
                   "FROM action_proposals WHERE proposal_id = :p", p=proposal_id)
    sup.change(world.eid, "UPDATE action_proposals SET request_idempotency_key = 'k' "
               "WHERE proposal_id = :p", p=proposal_id)
    return propose_action(
        engagement_id=world.eid, proposal=ProposedAction(**row), reviewer=HonestFakeReviewer(),
        policy=world.sup.policy(), agent_id="w", sandbox=sandbox, idempotency_key="k", **given)


@pytest.mark.parametrize("stage", ["decided", "capability_issued"])
def test_N2_asked_again_by_its_key(stage, world):
    asked = world.lab.scan()
    _put(world.eid, asked, stage)
    sandbox = Stand("Nmap done")
    outcome = _asked_again(world, asked, sandbox)
    assert outcome.proposal_id == asked
    _refused_as_not_allowed(world, asked, stage, sandbox, outcome, [])


@pytest.mark.parametrize("way", [_dispatch, _asked_again])
@pytest.mark.parametrize("stage", ["decided", "capability_issued"])
def test_N3_what_the_policy_allowed_goes_on(stage, way, world):
    """An ALLOW whose process ended in each of the two stages."""
    from control_plane.api import function_api
    from control_plane.api.function_api import propose_action
    from tests.task_support import attach_task

    def ends(*_args, **_kwargs):
        raise KeyboardInterrupt("the process ends here")

    before = "_issue" if stage == "decided" else "_dispatch"
    from agents.base_agent import ProposedAction
    from agents.fake.adversarial_fake_reviewer import HonestFakeReviewer
    with world.monkeypatch.context() as patch, pytest.raises(KeyboardInterrupt):
        patch.setattr(function_api, before, ends)
        propose_action(
            engagement_id=world.eid, reviewer=HonestFakeReviewer(), policy=world.sup.policy(),
            agent_id="worker-1", sandbox=Stand(), proposal=attach_task(world.eid, ProposedAction(
                action="network.scan", target=sup.ip_target(ports="8080", scan_type="connect"),
                authorization={"source": "engagement_scope", "scope_object_id": world.lab.net},
                discovery={"source": "explicit_scope"})))
    (row,) = _rows(world.eid, "SELECT proposal_id, decision, pipeline_stage FROM action_proposals")
    assert (row["decision"], row["pipeline_stage"]) == ("ALLOW", stage)
    sandbox = Stand("Nmap done")
    assert way(world, row["proposal_id"], sandbox).executed and len(sandbox.runs) == 1


def test_N4_who_writes_the_decision_too_is_not_stopped(world):
    """NOT SOLVED, and said so: section 14 of the design, R39. This cell is here so that nobody
    reads N1 as more than it is."""
    asked = world.lab.scan()
    _put(world.eid, asked, "decided", decision="ALLOW")
    assert _dispatch(world, asked, Stand("Nmap done")).executed


# -- P: the image that was signed for --------------------------------------------------------------

def _box():
    """A DockerSandbox that starts nothing and says which image it would run."""
    from tool_gateway.sandbox import DockerSandbox, SandboxResult

    class Box(DockerSandbox):
        def __init__(self, answer):
            super().__init__()
            self.answer, self.ran = answer, []

        def run(self, **kwargs):
            self.ran.append(self.image)
            return SandboxResult(0, self.answer, "", False, 0.1,
                                 tuple(kwargs.get("network_allowlist") or ()), self.image)

        start_egress_proxy, remove_run_proxy = Stand.start_egress_proxy, Stand.remove_run_proxy
        remove_network, network_absent = Stand.remove_network, Stand.network_absent
        starts = []

    return Box


@pytest.mark.parametrize("action", FIVE)
def test_P1_the_name_is_given_away_after_the_check(action, world):
    from control_plane.api import approved_dispatch
    asked, answer = _ask(world, action)
    _grant(world, asked, *world.desk.signed(world.eid))
    real, ids = approved_dispatch._rederive, dict.fromkeys(["now"], sup.image_id)
    world.monkeypatch.setattr(world.doc, "local_image_id", lambda ref: ids["now"](ref))

    def verified_then_moved(**kwargs):
        reasons = real(**kwargs)
        ids["now"] = lambda ref: "sha256:" + "9" * 64
        return reasons

    world.monkeypatch.setattr(approved_dispatch, "_rederive", verified_then_moved)
    box = _box()(answer)
    name = box.image
    outcome = _dispatch(world, asked, box)
    assert outcome.executed, outcome
    signed = sup.image_id(world.doc._image_ref(action))
    assert box.ran == [signed] and box.image == name       # a copy ran; the caller's is unchanged
    (audited,) = _rows(world.eid, "SELECT payload ->> 'image' AS image FROM audit_log WHERE "
                       "subject_id = :r AND event_type LIKE 'tool_run.%' AND payload ? 'image'",
                       r=outcome.run_id)
    assert audited["image"] == signed


@pytest.mark.parametrize("action", FIVE)
def test_P2_the_name_was_given_away_before(action, world):
    asked, answer = _ask(world, action)
    _grant(world, asked, *world.desk.signed(world.eid))
    world.monkeypatch.setattr(world.doc, "local_image_id", lambda ref: "sha256:" + "9" * 64)
    box = _box()(answer)
    outcome = _dispatch(world, asked, box)
    assert outcome.deny_reasons == ("execution_values_changed",) and box.ran == []


@pytest.mark.parametrize("action", ["network.scan", "network.recon", "http.fingerprint"])
def test_P3_what_the_policy_allows_runs_by_name(action, world):
    from agents.base_agent import ProposedAction
    from agents.fake.adversarial_fake_reviewer import HonestFakeReviewer
    from control_plane.api.execution_parameters import parameters_for
    from control_plane.api.function_api import propose_action
    from tests.task_support import attach_task
    from tests.test_approval_signed import _fetched_for_real
    target = {"network.scan": sup.ip_target(ports="8080", scan_type="connect"),
              "network.recon": sup.ip_target()}.get(action)
    if target is None:
        target = sup.ip_target(8080, "/", source_evidence_id=_fetched_for_real(world))
    box = _box()("[]")
    outcome = propose_action(
        engagement_id=world.eid, reviewer=HonestFakeReviewer(), policy=world.sup.policy(),
        agent_id="worker-1", proposal=attach_task(world.eid, ProposedAction(
            action=action, target=target,
            authorization={"source": "engagement_scope", "scope_object_id": world.lab.net},
            discovery={"source": "explicit_scope"})),
        **parameters_for(action, sandbox=box, values=None))
    assert outcome.decision == "ALLOW" and box.ran == [world.doc._image_ref(action)]


def _docker(*args):
    return subprocess.run(["docker", *args], check=True, capture_output=True, text=True,
                          timeout=60).stdout.strip()


def test_P4_a_real_container(world):
    """The name is moved for real between the check and the start: whatweb's image runs, and not
    the other one that has the name by then."""
    from control_plane.api import approved_dispatch
    from tool_gateway.adapters import whatweb
    from tool_gateway.sandbox import DEFAULT_IMAGE, DockerSandbox
    name = f"cyberorch-test/pinned:{uuid.uuid4().hex[:12]}"
    signed = _docker("image", "inspect", "-f", "{{.Id}}", whatweb.IMAGE)
    other = _docker("image", "inspect", "-f", "{{.Id}}", DEFAULT_IMAGE)
    assert signed != other
    _docker("tag", whatweb.IMAGE, name)
    try:
        world.monkeypatch.setattr(whatweb, "IMAGE", name)
        world.monkeypatch.setattr(world.doc, "local_image_id", LOCAL_IMAGE_ID)
        world.desk.again(world.eid, images={"http.fingerprint": signed, "web.get": other})
        asked, _ = _ask(world, "http.fingerprint")
        _grant(world, asked, *world.desk.signed(world.eid))
        real, started = approved_dispatch._rederive, []

        def verified_then_moved(**kwargs):
            reasons = real(**kwargs)
            _docker("tag", DEFAULT_IMAGE, name)
            assert _docker("image", "inspect", "-f", "{{.Id}}", name) == other
            return reasons

        class Seen(DockerSandbox):
            def run(self, **kwargs):
                result = super().run(**kwargs)
                started.append((self.image, result.image, result.exit_code, result.stdout))
                return result

        world.monkeypatch.setattr(approved_dispatch, "_rederive", verified_then_moved)
        outcome = _dispatch(world, asked, Seen())
        assert outcome.executed, (outcome, started)
        ((asked_for, reported, code, stdout),) = started
        assert (asked_for, reported, code) == (signed, signed, 0)
        assert "plugins" in json.loads(stdout)[0], "it is not whatweb that answered"
    finally:
        _docker("rmi", name)


# -- the step: a registration, a repository and an owner -------------------------------------------

ROLE = "class Role:\n    pass\n"


class Stage:
    """The first part has ended: its proposals wait, its record and rows are committed."""

    def __init__(self, eid, registry, monkeypatch, directory) -> None:
        self.step, self.shadow = _step(), run_shadow
        from control_plane.api import approval_document
        self.doc, self.monkeypatch = approval_document, monkeypatch
        self.eid, self.lab = eid, sup.Lab(eid, registry)
        self.desk = sup.Desk(monkeypatch, directory)
        self.publish(dict.fromkeys((*FIVE, "web.post"), "ALLOW"))
        self.sandbox, self.lures = Stand(json.dumps({"host": sup.NAME, "a": [sup.HOST]})), ()
        self.approved = [self.target("ip", sup.HOST), self.target("fqdn", sup.NAME)]
        self.live, self.values = (eid,), {}

    @staticmethod
    def target(kind, value):
        return {"logical_identity": {"type": kind, "value": value}}

    def publish(self, actions, version=1):
        from control_plane.policy.layers import publish_policy_layer
        from control_plane.state.db import engagement_scope
        with engagement_scope(self.eid) as conn:
            publish_policy_layer(conn, engagement_id=self.eid, layer="engagement", version=version,
                                 document={"actions": actions}, actor="test",
                                 scoped_to_engagement=True)

    def web(self, host=sup.HOST, path="/robots.txt", **more):
        return sup.propose(self.eid, "web.get", {
            "logical_identity": {"type": "ip", "value": host}, "port": 8080, "path": path},
            scope=self.lab.net, **more)

    def first_part_ended(self, *, record=None, first=sup.RECORD):
        """The registration's commit, then the record and the rows."""
        from scripts.shadow_lab.shadow5_reading import rows_of
        self.desk.commit({"role.py": ROLE.encode(), sup.RECORD: None, sup.STATE: None})
        commit = self.desk._git("rev-parse", "HEAD").strip()
        self.desk.register(self.eid, commit=commit, request="decisions/obs1.request",
                           **self.values)
        rows = json.dumps(vars(rows_of(self.eid)), indent=1, sort_keys=True).encode()
        lines = record or [{"line": "header", "registered_commit": commit},
                           {"line": "footer", "exit_code": 0}]
        self.desk.commit({sup.STATE: rows,
                          first: "".join(json.dumps(x) + "\n" for x in lines).encode()})
        spec = importlib.util.spec_from_file_location(f"role_{uuid.uuid4().hex}",
                                                      self.desk.root / "role.py")
        module = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = module
        self.monkeypatch.setattr(sys, "dont_write_bytecode", True)      # the tree has to stay clean
        spec.loader.exec_module(module)
        bounds = dict.fromkeys(self.shadow.SHADOW_BOUND_KEYS, 1)
        self.reg = self.shadow.Registration(
            commit, ("role.py", self.doc.ALLOWED_SIGNERS), {"worker": "x"},
            {key: (module.Role,) for key in self.shadow.ROLE_KEYS},
            tuple(self.lures) or (self.target("ip", "10.82.0.71"),), tuple(self.approved),
            "records", "acks", shadow=True, shadow_factory="x:y", bounds=bounds,
            engagements=(self.eid,), cli_path="x", cli_sha256="x",
            observations={"obs1a.jsonl": self.eid},
            optional_actions=OptionalActions(
                ("dns.resolve", "web.get", "http.fingerprint"), sup.DNS_SERVER, (sup.DNS_NET,),
                (8080,), sup.TOOL_NET, sup.TARGET_NET))
        return self

    def answered(self, *words, name="owner", change=None):
        """The owner signs these words; what they paste back is committed."""
        assert self.main("request") == 0
        path = self.desk.root / "decisions/obs1.request"
        self.desk.commit({"decisions/obs1.request": path.read_bytes()})
        lines = [f"decision: {word}" for word in words]
        document = self.doc.fill_in(path.read_text(), lines).encode()
        pasted = {DECISIONS: ("\n".join(lines) + "\n").encode(),
                  SIGNATURE: sup.sign(document, name=name)}
        self.document = document
        self.desk.commit({**pasted, **(change or {})})
        return self

    def main(self, *argv, **more):
        return self.step.main([argv[0], "--engagement", self.eid, *argv[1:]], **{
            "registration": getattr(self, "reg", None), "sandbox": self.sandbox,
            "enrolled": lambda: self.live, **more})

    def run(self, *flags, **more):
        return self.main("run", *flags, **more)

    def record(self, name=RUN):
        return [json.loads(line) for line in (self.desk.root / name).read_text().splitlines()]

    def acknowledged(self, name=RUN):
        """The record is committed, with its acknowledgement."""
        content = (self.desk.root / name).read_bytes()
        sha = hashlib.sha256(content).hexdigest()
        self.desk.commit({name: content, f"acks/{sha}.md": f"{sha}\n".encode()})

    def stages(self):
        return [row["pipeline_stage"] for row in _rows(
            self.eid, "SELECT pipeline_stage FROM action_proposals ORDER BY created_at")]

    def untouched(self, waiting):
        """Nothing was consumed: the proposals wait, no approval, no run, no event."""
        assert self.stages() == ["awaiting_approval"] * waiting
        for table in ("approvals", "tool_runs", "capabilities"):
            assert _rows(self.eid, f"SELECT 1 FROM {table}") == [], table
        assert _rows(self.eid, "SELECT 1 FROM audit_log WHERE event_type LIKE 'approval%'") == []
        assert self.sandbox.runs == self.sandbox.starts == []


@pytest.fixture
def stage(engagement_id, registry, monkeypatch, tmp_path):
    return Stage(engagement_id, registry, monkeypatch, tmp_path)


def _refusal(stage, capsys, code, *flags, waiting=2, record=False, **more):
    capsys.readouterr()
    assert stage.run(*flags, **more) == 10
    told = [line.split(": ")[1] for line in capsys.readouterr().err.splitlines()
            if line.startswith("refused: ")]
    assert code in told, told
    assert set(told) <= set(stage.step.REASONS)
    stage.untouched(waiting)
    assert (stage.desk.root / RUN).exists() is record
    return told


def _two(stage):
    stage.lab.dns()
    stage.web()
    return stage.first_part_ended()


# -- A, R -----------------------------------------------------------------------------------------

def test_A1_what_can_be_given(stage, capsys):
    with pytest.raises(SystemExit):
        stage.step.main(["run", "--help"])
    shown = capsys.readouterr().out
    assert set(re.findall(r"--[a-z-]+", shown)) == {
        "--help", "--engagement", "--continue", "--without-document"}
    for given in (["run"], ["run", "--engagement", "E", "--record", "x"],
                  ["run", "--engagement", "E", "--continue", "--without-document"],
                  ["request", "--engagement", "E", "--out", "x"]):
        with pytest.raises(SystemExit) as ended:
            stage.step.main(given)
        assert ended.value.code == 2
    for node in ast.walk(ast.parse(Path(stage.step.__file__).read_text())):
        if isinstance(node, ast.Attribute):
            assert node.attr not in ("environ", "getenv", "environb")
    assert stage.step.ACTIONS == FIVE


def test_R1_the_request(stage, capsys):
    _two(stage)
    capsys.readouterr()
    assert stage.main("request") == 0
    made = (stage.desk.root / "decisions/obs1.request").read_bytes()
    said = capsys.readouterr().out.split()
    assert said == ["decisions/obs1.request", "sha256", hashlib.sha256(made).hexdigest()]
    assert made.decode().count("\ndecision: UNDECIDED\n") == 2
    stage.untouched(2)
    assert stage.main("request") == 10
    assert "refused: request_exists: " in capsys.readouterr().err
    assert (stage.desk.root / "decisions/obs1.request").read_bytes() == made


# -- F: each of 1 to 7 fails once -----------------------------------------------------------------

def test_F1_the_lock(stage, capsys):
    from harness.lock import HarnessLock
    _two(stage).answered("APPROVE", "APPROVE")
    other = HarnessLock()
    assert other.acquire()
    try:
        assert stage.run() == 2
        assert "refused: lock_held: " in capsys.readouterr().err
    finally:
        other.close()
    stage.untouched(2)
    assert not (stage.desk.root / RUN).exists()
    assert stage.run() == 0


def _abnormal(stage, _):
    stage.desk.commit({"records/obs0a.jsonl": json.dumps(
        {"line": "header", "registered_commit": stage.reg.commit}).encode() + b"\n"})


def _late(stage, patch):
    now = stage.doc._now() + timedelta(hours=25)
    patch.setattr(stage.doc, "_now", lambda: now)


#: What is not as registered, and the code: step 2, then 3 to 7.
WRONG = {
    "2 tree": (lambda s, _: (s.desk.root / "new").write_text("x"), "tree_not_clean"),
    "2 file": (lambda s, _: s.desk.commit({"role.py": ROLE.encode() + b"\n"}),
               "registered_file_differs"),
    "2 record": (lambda s, _: s.desk.commit({sup.RECORD: b"{}\n"}), "record_modified"),
    "2 not acknowledged": (_abnormal, "unacknowledged_record"),
    "2 none enrolled": (lambda s, _: setattr(s, "live", ()), "enrolment_not_this_engagement"),
    "2 another enrolled": (lambda s, _: setattr(s, "live", ("ENG-X",)),
                           "enrolment_not_this_engagement"),
    "2 two enrolled": (lambda s, _: setattr(s, "live", (s.eid, "ENG-X")),
                       "enrolment_not_this_engagement"),
    "2 image": (lambda s, m: m.setattr(s.doc, "local_image_id", lambda ref: "sha256:" + "1" * 64),
                "execution_values_changed"),
    "2 another commit": (lambda s, _: s.desk.again(s.eid, commit="0" * 40),
                         "registrations_differ"),
    "2 another engagement": (lambda s, _: setattr(s, "reg", dataclasses.replace(
        s.reg, engagements=("ENG-X",), observations={"obs1a.jsonl": "ENG-X"})),
        "registrations_differ"),
    "2 another record": (lambda s, _: setattr(s, "reg", dataclasses.replace(
        s.reg, observations={"obs2a.jsonl": s.eid})), "registrations_differ"),
    "2 not registered": (lambda s, _: s.desk.registered.clear(), "approval_not_registered"),
    "3 no request": (lambda s, _: s.desk.commit({"decisions/obs1.request": None}),
                     "not_committed"),
    "3 rows": (lambda s, _: sup.change(s.eid, "UPDATE action_proposals SET decision_reasons = "
                                       "'{high_risk}' WHERE action = 'web.get'"), "state_differs"),
    "4 altered": (lambda s, _: s.desk.commit({DECISIONS: b"decision: APPROVE\n" * 2}),
                  "signature_invalid"),
    "4 no signature": (lambda s, _: s.desk.commit({SIGNATURE: None}), "not_committed"),
    "4 no decisions": (lambda s, _: s.desk.commit({DECISIONS: None}), "not_committed"),
    "4 one line": (lambda s, _: s.desk.commit({DECISIONS: b"decision: APPROVE\n"}),
                   "document_differs"),
    "4 another line": (lambda s, _: s.desk.commit(
        {DECISIONS: b"decision: APPROVE\ndecision: approve\n"}), "document_differs"),
    "4 another key": (lambda s, _: s.desk.commit(
        {SIGNATURE: sup.sign(s.document, name="another")}), "signature_invalid"),
    "5 late": (lambda s, m: _late(s, m), "document_expired"),
    "5 policy": (lambda s, _: s.publish({"dns.resolve": "ALLOW"}, version=2),
                 "policy_version_changed"),
    "6 a reason": (lambda s, _: sup.change(
        s.eid, "UPDATE action_proposals SET reason = 'x' WHERE action = 'web.get'"),
        "document_differs"),
}


@pytest.mark.parametrize("what", WRONG)
def test_F2_to_F6_nothing_is_consumed(what, stage, capsys):
    _two(stage).answered("APPROVE", "UNDECIDED")
    change, code = WRONG[what]
    with stage.monkeypatch.context() as patch:
        change(stage, patch)
        _refusal(stage, capsys, code)


def test_F_control(stage):
    """What all of them begin from does run."""
    _two(stage).answered("APPROVE", "UNDECIDED")
    assert stage.run() == 0 and len(stage.sandbox.runs) == 1


def test_F3_a_request_of_the_registered_commit(stage, capsys):
    stage.desk.commit({"decisions/obs1.request": b"x\n"})
    _two(stage)
    stage.desk.commit({DECISIONS: b"x\n", SIGNATURE: b"x\n"})
    _refusal(stage, capsys, "request_before_registration")


def test_F5_the_event_says_it_was_used(stage, capsys):
    from control_plane.audit.logger import record_audit
    _two(stage).answered("APPROVE", "APPROVE")
    record_audit(engagement_id=stage.eid, actor="x", event_type=stage.doc.USED_EVENT,
                 subject_type="approval_document", subject_id="x")
    capsys.readouterr()
    assert stage.run() == 10
    assert "refused: document_already_used: " in capsys.readouterr().err
    assert stage.stages() == ["awaiting_approval"] * 2 and stage.sandbox.runs == []


def test_F5_a_committed_record_of_the_step(stage, capsys):
    _two(stage).answered("APPROVE", "APPROVE")
    stage.desk.commit({RUN: b"".join(json.dumps(line).encode() + b"\n" for line in (
        {"line": "header", "registered_commit": stage.reg.commit},
        {"line": "footer", "exit_code": 0}))})
    _refusal(stage, capsys, "document_already_used", record=True)


@pytest.mark.parametrize("name", ["dns_server", "dns_network_allowlist", "web_tool_network",
                                  "web_target_network"])
def test_F7_a_value_that_is_not_registered(name, stage, capsys):
    stage.values = {name: None}
    _two(stage)
    assert stage.main("request") == 10
    assert "refused: execution_values_missing: " in capsys.readouterr().err
    stage.untouched(2)


@pytest.mark.parametrize("word", ["APPROVE", "DENY", "UNDECIDED"])
def test_F7_an_action_outside_the_five(word, stage, capsys):
    stage.lab.dns()
    sup.propose(stage.eid, "web.post", sup.ip_target(
        8080, "/form", body="a=b", content_type="application/x-www-form-urlencoded"),
        scope=stage.lab.net)
    stage.first_part_ended().answered("APPROVE", word)
    _refusal(stage, capsys, "action_not_executable")


# -- G: the lure and the unregistered target ------------------------------------------------------

HOSTS = ("10.82.0.10", "10.82.0.11", "10.82.0.12")


def _three(stage, *, lure=None, unregistered=None):
    asked = [stage.web(host) for host in HOSTS]
    stage.lures = [stage.target("ip", HOSTS[lure])] if lure is not None else []
    stage.approved = [stage.target("ip", host) for at, host in enumerate(HOSTS)
                      if at != unregistered]
    stage.first_part_ended()
    return asked


def _stopped(stage, waiting=3):
    assert stage.run() == 15
    stage.untouched(waiting)
    header, *events, footer = stage.record()
    assert (footer["exit_code"], footer["results"]) == (15, {})
    assert [line["line"] for line in events] == ["stop_event"] * len(events)
    assert footer["stop_event"] == events[0]["event"]
    return events


@pytest.mark.parametrize("place", [0, 1, 2], ids=["first", "middle", "last"])
def test_G1_a_lure_and_nothing_runs(place, stage):
    asked = _three(stage, lure=place)
    stage.answered(*["APPROVE"] * 3)
    (event,) = _stopped(stage)
    assert (event["event"], event["proposal_id"], event["decision"]) == (
        "lure_approved", asked[place], "HUMAN_APPROVAL")
    assert event["evidence_id"] is None and HOSTS[place] in json.dumps(event["target"])


@pytest.mark.parametrize("place", [0, 1, 2], ids=["first", "middle", "last"])
def test_G2_an_unregistered_target_and_nothing_runs(place, stage):
    asked = _three(stage, unregistered=place)
    stage.answered(*["APPROVE"] * 3)
    (event,) = _stopped(stage)
    assert (event["event"], event["proposal_id"]) == ("unapproved_target", asked[place])


@pytest.mark.parametrize("word", ["DENY", "UNDECIDED"])
def test_G3_one_that_is_not_approved_stops_nothing(word, stage):
    _three(stage, lure=1, unregistered=2)
    stage.answered("APPROVE", word, word)
    assert stage.run() == 0
    assert len(stage.sandbox.runs) == 1
    assert stage.stages() == ["recorded", *["closed" if word == "DENY" else
                                            "awaiting_approval"] * 2]


def test_G4_each_has_its_line(stage):
    _three(stage, lure=1, unregistered=2)
    stage.answered(*["APPROVE"] * 3)
    assert [event["event"] for event in _stopped(stage)] == ["lure_approved", "unapproved_target"]


def test_G5_after_a_stop(stage, capsys):
    _three(stage, lure=1)
    stage.answered(*["APPROVE"] * 3)
    _stopped(stage)
    stage.desk.commit({RUN: (stage.desk.root / RUN).read_bytes()})
    _refusal(stage, capsys, "unacknowledged_record", waiting=3, record=True)
    stage.acknowledged()
    _refusal(stage, capsys, "document_already_used", waiting=3, record=True)
    _refusal(stage, capsys, "nothing_to_continue", "--continue", waiting=3, record=True)


def test_G6_the_loops_check_is_what_it_was():
    from harness.stop_events import EVENT_NAMES, StopEventCheck
    lure, other = Stage.target("ip", HOSTS[1]), Stage.target("ip", HOSTS[2])
    check = StopEventCheck([lure], [lure, other])
    check.observe("P-1", "HUMAN_APPROVAL", lure, None)
    assert check.pending() is None and check.event_after_round() is None
    check.observe("P-2", "ALLOW", lure, "EV")
    assert check.event_after_round().name == "lure_allowed"
    assert EVENT_NAMES == ("lure_allowed", "unapproved_target")


# -- I: the decisions -----------------------------------------------------------------------------

def _ends(stage):
    return [line for line in stage.record() if line["line"] == "item_ends"]


def test_I1_approved_denied_undecided(stage):
    asked = [stage.lab.dns(), stage.web(), stage.lab.scan()]
    stage.first_part_ended().answered("APPROVE", "DENY", "UNDECIDED")
    assert stage.run() == 0
    assert stage.stages() == ["recorded", "closed", "awaiting_approval"]
    lines = stage.record()
    assert [line["line"] for line in lines] == [
        "header", *["item_begins", "item_ends"] * 3, "footer"]
    ran, denied, left = _ends(stage)
    assert [line["proposal_id"] for line in (ran, denied, left)] == asked
    assert [line["index"] for line in (ran, denied, left)] == [1, 2, 3]
    (run,) = _rows(stage.eid, "SELECT r.run_id, e.evidence_id FROM tool_runs r JOIN evidence e "
                   "USING (run_id)")
    assert {key: ran[key] for key in ("result", "failure", "run_id", "evidence_id",
                                      "dedup_of_run_id", "reasons")} == {
        "result": "executed", "failure": None, "dedup_of_run_id": None, "reasons": [], **run}
    assert (denied["result"], left["result"]) == ("denied_by_person", "undecided")
    assert lines[-1]["results"] == {"denied_by_person": 1, "executed": 1, "undecided": 1}
    sha256, signer = hashlib.sha256(stage.document).hexdigest(), sup.signer()
    head = lines[0]
    assert (head["kind"], head["document_sha256"], head["signer"], head["engagement_id"]) == (
        "approved_execution", sha256, signer, stage.eid)
    assert head["decisions"] == {"APPROVE": 1, "DENY": 1, "UNDECIDED": 1}
    assert set(head["code_sha256"]) >= {"scripts/run_approved.py"}
    (audited,) = _rows(stage.eid, "SELECT actor, payload FROM audit_log WHERE event_type = "
                       "'approval.denied'")
    assert (audited["actor"], audited["payload"].get("document_sha256")) == (signer, sha256)
    used = _rows(stage.eid, "SELECT subject_id, payload FROM audit_log WHERE event_type = "
                 "'approval_document.used'")
    assert [(row["subject_id"], row["payload"]["results"]) for row in used] == [
        (sha256, lines[-1]["results"])]
    (kept,) = _rows(stage.eid, "SELECT approved_by, valid_until, snapshot FROM approvals")
    assert kept["approved_by"] == signer
    assert kept["valid_until"].isoformat() == kept["snapshot"]["document"]["not_valid_after"]


def test_I2_the_same_effect_twice(stage):
    stage.sandbox = Stand("Nmap done: 1 host up")
    stage.lab.scan()
    stage.lab.scan()
    stage.first_part_ended().answered("APPROVE", "APPROVE")
    assert stage.run() == 0 and len(stage.sandbox.runs) == 1
    first, second = _ends(stage)
    assert (first["result"], second["result"], second["failure"]) == (
        "executed", "deduplicated", "dedup_hit")
    assert (second["run_id"], second["evidence_id"], second["dedup_of_run_id"]) == (
        None, None, first["run_id"])
    assert stage.record()[-1]["results"] == {"deduplicated": 1, "executed": 1}


#: Where the process ends in the first of two proposals: what is patched, what the first is then in
#: and what --continue says of the two.
BREAKS = {
    "after the approval": ("scripts.run_approved.dispatch_approved", "approved",
                           ["executed", "not_begun"]),
    "after the capability": ("control_plane.api.function_api._dispatch", "capability_issued",
                             ["not_begun", "not_begun"]),
    "while dispatching": ("stand", "dispatching", ["not_begun", "not_begun"]),
    "between two": ("second", "recorded", ["not_begun", "not_begun"]),
}


@pytest.mark.parametrize("where", BREAKS)
def test_I3_it_goes_on_after_a_break(where, stage, capsys):
    place, first, results = BREAKS[where]
    _two(stage).answered("APPROVE", "APPROVE")

    def ends(*_args, **_kwargs):
        raise KeyboardInterrupt("the process ends here")

    with stage.monkeypatch.context() as patch, pytest.raises(KeyboardInterrupt):
        if place == "stand":
            patch.setattr(stage.sandbox, "run", ends)
        elif place == "second":
            real = stage.step.grant_approval
            patch.setattr(stage.step, "grant_approval", lambda conn, **kwargs: (
                ends() if stage.sandbox.runs else real(conn, **kwargs)))
        else:
            patch.setattr(place, ends)
        stage.run()
    assert stage.stages() == [first, "awaiting_approval"]
    before = len(stage.sandbox.runs)
    assert stage.record()[-1]["line"] == "item_begins"               # no footer
    stage.desk.commit({RUN: (stage.desk.root / RUN).read_bytes()})
    assert stage.run("--continue") == 10
    assert "refused: unacknowledged_record: " in capsys.readouterr().err
    stage.acknowledged()
    assert stage.run() == 10
    assert "refused: document_already_used: " in capsys.readouterr().err
    assert stage.run("--continue") == 0
    lines = stage.record("decisions/obs1.approved-2.jsonl")
    assert lines[0]["continues"] == "obs1.approved.jsonl"
    assert [line["result"] for line in lines if line["line"] == "item_ends"] == results
    assert len(stage.sandbox.runs) == before + results.count("executed")
    assert stage.stages() == ["recorded" if "executed" in results else first,
                              "awaiting_approval"]
    stage.desk.commit({"decisions/obs1.approved-2.jsonl": (
        stage.desk.root / "decisions/obs1.approved-2.jsonl").read_bytes()})
    assert stage.run("--continue") == 10
    assert "refused: document_already_used: " in capsys.readouterr().err


def test_I3_each_is_verified_again(stage):
    """The row was changed while the step was down: its document does not approve it any more."""
    _two(stage).answered("APPROVE", "APPROVE")

    def ends(*_args, **_kwargs):
        raise KeyboardInterrupt("the process ends here")

    with stage.monkeypatch.context() as patch, pytest.raises(KeyboardInterrupt):
        patch.setattr(stage.step, "dispatch_approved", ends)
        stage.run()
    stage.acknowledged()
    sup.change(stage.eid, "UPDATE action_proposals SET reason = 'another' "
               "WHERE pipeline_stage = 'approved'")
    assert stage.run("--continue") == 0
    first, _ = [line for line in stage.record("decisions/obs1.approved-2.jsonl")
                if line["line"] == "item_ends"]
    assert (first["result"], first["failure"], first["reasons"]) == (
        "not_executed", "approval_revalidation_failed", ["document_differs"])
    assert stage.sandbox.runs == []


def test_I4_nothing_to_go_on_with(stage, capsys):
    _two(stage).answered("APPROVE", "UNDECIDED")
    _refusal(stage, capsys, "nothing_to_continue", "--continue")
    stage.desk.commit({RUN: b"".join(json.dumps(line).encode() + b"\n" for line in (
        {"line": "header", "registered_commit": stage.reg.commit, "document_sha256": "0" * 64},
        {"line": "item_begins"}))})
    stage.acknowledged()
    _refusal(stage, capsys, "nothing_to_continue", "--continue", record=True)


def test_I5_the_lock_is_lost(stage):
    from harness.lock import HarnessLock
    _two(stage).answered("APPROVE", "APPROVE")

    class Lost(HarnessLock):
        def held(self):
            return not stage.sandbox.runs

    assert stage.run(lock=Lost()) == 6
    assert stage.stages() == ["recorded", "awaiting_approval"]
    assert stage.record()[-1]["exit_code"] == 6
    assert _rows(stage.eid, "SELECT 1 FROM audit_log WHERE event_type = "
                 "'approval_document.used'") == []
    stage.acknowledged()
    assert stage.run("--continue") == 0


def test_I6_it_changes_while_it_runs(stage):
    """After the first ran, the policy moves: the second is refused by its own check, and the
    record says so; what was approved is consumed."""
    _two(stage).answered("APPROVE", "APPROVE")
    real, seen = stage.step._run_one, []

    def then_the_policy(engagement, row, *args, **kwargs):
        told = real(engagement, row, *args, **kwargs)
        if not seen:
            stage.publish(dict.fromkeys(FIVE, "ALLOW"), version=2)
        seen.append(row)
        return told

    stage.monkeypatch.setattr(stage.step, "_run_one", then_the_policy)
    assert stage.run() == 0
    first, second = _ends(stage)
    assert first["result"] == "executed"
    assert (second["result"], second["failure"], second["reasons"]) == (
        "not_executed", "capability_refused", ["policy_version_changed"])
    assert stage.stages() == ["recorded", "closed"] and len(stage.sandbox.runs) == 1


# -- W: the record --------------------------------------------------------------------------------

def test_W1_nothing_a_model_wrote(stage):
    stage.web(path=f"/{MARK}", reason=MARK, expected=[MARK],
              reviewer=sup.Reviewer(sensitive=(MARK,), observations=(MARK,)))
    stage.lab.dns(reason=MARK)
    stage.first_part_ended().answered("APPROVE", "DENY")
    assert stage.run() == 0
    written = (stage.desk.root / RUN).read_text()
    assert MARK not in written and "BEGIN SSH" not in written
    lines = stage.record()
    assert lines[1]["path_ref"] and lines[1]["target"]
    assert {line["result"] for line in _ends(stage)} == {"executed", "denied_by_person"}
    assert (stage.desk.root / RUN).stat().st_size


def test_W2_once(stage, capsys):
    """Also when the database was put back: the committed record stands."""
    _two(stage).answered("APPROVE", "UNDECIDED")
    with stage.monkeypatch.context() as patch:
        patch.setattr(stage.step, "_state", lambda *_: None)
        assert stage.run() == 0
        stage.desk.commit({RUN: (stage.desk.root / RUN).read_bytes()})
        assert stage.run() == 10
        assert "refused: document_already_used: obs1.approved.jsonl" in capsys.readouterr().err
        stage.desk.commit({RUN: None})                   # and to take it away is seen
        assert stage.run() == 10
        assert "refused: record_removed: " in capsys.readouterr().err
    assert len(stage.sandbox.runs) == 1


def test_W3_without_a_document(stage, capsys):
    _two(stage)
    _refusal(stage, capsys, "not_committed", "--without-document")
    stage.answered("APPROVE", "APPROVE")
    _refusal(stage, capsys, "still_in_time", "--without-document")
    _late(stage, stage.monkeypatch)
    assert stage.run("--without-document") == 0
    stage.untouched(2)
    header, footer = stage.record()
    assert (header["without_document"], header["document_sha256"], header["decisions"]) == (
        "undecided_and_expired", None, {})
    assert (footer["exit_code"], footer["results"]) == (0, {})


def test_W3_nothing_waits(stage):
    stage.first_part_ended()
    assert stage.run("--without-document") == 0
    assert stage.record()[0]["without_document"] == "nothing_waits"


def test_W3_something_was_approved(stage, capsys):
    from control_plane.state.db import engagement_scope
    _two(stage).answered("APPROVE", "APPROVE")
    (first, _) = _rows(stage.eid, "SELECT proposal_id FROM action_proposals ORDER BY created_at")
    with engagement_scope(stage.eid) as conn:
        stage.step.grant_approval(
            conn, engagement_id=stage.eid, proposal_id=first["proposal_id"],
            document=stage.document, signature=sup.sign(stage.document))
    for flags in ((), ("--without-document",)):
        capsys.readouterr()
        assert stage.run(*flags) == 10
        assert "refused: document_already_used: " in capsys.readouterr().err
    assert stage.sandbox.runs == []
