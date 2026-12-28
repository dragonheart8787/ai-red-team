"""D69-APPROVE, group 2: an approval needs its signature (plan item 301).

``docs/D69_APPROVE_STAGE1_DESIGN.md``, sections 5, 7 and 8 and tables E, F, H, J, and what of I has
no execution step. No model is called and nothing is scanned: the proposals are the test's own, in
test engagements, and what runs is a stand-in for the sandbox. The signatures are real ones, of a
key made for the session (``approval_support``).
"""

# BEGIN PREREGISTERED
# Fixed before the change. Every cell but H3 asks for something the change adds (_new) first, so
# before it each fails with an ImportError; H3 holds before and after: that is what it is for.
#
# | id  | input                                             | expected                             |
# |-----|---------------------------------------------------|--------------------------------------|
# | E1  | grant_approval without a document, without a      | signature_required                   |
# |     | signature, with neither; engagements named        |                                      |
# |     | ENG-TEST, ENG-SIM, ENG-SHADOW; both, right, and   |                                      |
# |     | an approver named beside them                     |                                      |
# | E2  | grant_approval called directly with: an altered   | the document's code; no approval, no |
# |     | document; another namespace, another key; no      | audited grant, still awaiting; and   |
# |     | signers, two; no ssh-keygen; DENY; UNDECIDED; a   | (where the state can be put back) a  |
# |     | proposal it lacks; another engagement's; after    | right document still approves it     |
# |     | its time; a proposal more; a changed target       |                                      |
# | E3  | another document after one approved something;    | document_already_used; also when the |
# |     | both at the same moment                           | second waited for the first          |
# | E4  | a row the application wrote into approvals: no    | approval_revalidation_failed with    |
# |     | document, an altered one, DENY, UNDECIDED,        | the code; closed; nothing issued,    |
# |     | another proposal's block, another nameserver's or | nothing run                          |
# |     | network's execution values; a proposal changed    |                                      |
# |     | between being read and being checked              |                                      |
# | E5  | an approval asked for a week from a document of   | valid_until is the document's;       |
# |     | one hour; one asked for a minute; a dispatch      | a minute; document_expired           |
# |     | after the document's time                         |                                      |
# | E6  | who approved                                      | owner and the key's fingerprint, in  |
# |     |                                                   | the row, the audit and the snapshot  |
# | F1  | every refusal of E2 again, looked at afterwards   | nothing consumed (in E2's cells)     |
# | H1  | each of the five actions approved and dispatched  | it runs with the registered values;  |
# |     |                                                   | the snapshot has them                |
# | H2  | the three registered actions, each of the four    | caller_values_refused; still         |
# |     | values a caller could give                        | approved; nothing ran                |
# | H3  | what the loop gives propose_action for each of    | keyword by keyword what it was       |
# |     | the five actions                                  | before the change                    |
# | H4  | after the approval: another registered network,   | document_differs;                    |
# |     | another nameserver, another image here            | execution_values_changed             |
# | H5  | a DockerSandbox for an approved dns.resolve,      | the action's own image               |
# |     | web.get, http.fingerprint                         |                                      |
# | I1  | one document: APPROVE, DENY, UNDECIDED            | the first runs, the second is denied |
# |     |                                                   | without a signature, the third waits |
# | I2  | a dispatch that broke before it issued, and the   | both go on from the same document    |
# |     | next approval after it                            |                                      |
# | I3  | two approved proposals of one effect              | the second is the first's result     |
# | I4  | a proposal that comes after the approval          | the approved one still runs          |
# | J1  | the command, the web console and the operator     | signature_required: 2, 409, 409;     |
# |     | console, for engagements of the three names       | nothing written                      |
# | J2  | the parameters and the text of what approves and  | no approver, no signers, no          |
# |     | dispatches                                        | environment, no name of an exemption |
# | J3  | the operator console's page                       | cannot be pressed; why               |
# | R1  | revoke_approval: approved; then list, dispatch    | closed, approval_revoked, audited;   |
# |     | and approve it again                              | not listed, not run, not approved    |
# | R2  | revoke: waiting, denied, run, unknown, another    | refused; nothing written             |
# |     | engagement's, no name                             |                                      |
# | R3  | the command revoke                                | the same, 0; refused, 2              |
#
# Mutations are in scripts/mutations_approval_signed.py (commit B); item 302 lists them with the
# cells that must turn red.
# END PREREGISTERED

from __future__ import annotations

import ast
import inspect
import json
import threading
import time
import uuid
from datetime import timedelta
from pathlib import Path
from types import SimpleNamespace

import pytest
from sqlalchemy import text

from tests.helpers import committing_scope

REPO = Path(__file__).resolve().parents[1]
NAMES = ("ENG-TEST-0123456789", "ENG-SIM-0123456789ab", "ENG-SHADOW-0123456789")
BODY = "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<html>inventory</html>"


def _new():
    """What the change adds."""
    from control_plane.api import execution_parameters
    from control_plane.api.approvals import revoke_approval
    from tests import approval_support
    assert execution_parameters and revoke_approval
    return approval_support


@pytest.fixture
def world(engagement_id, registry, monkeypatch, tmp_path):
    sup = _new()
    from control_plane.api import approval_document
    desk = sup.Desk(monkeypatch, tmp_path)
    desk.register(engagement_id)
    return SimpleNamespace(eid=engagement_id, lab=sup.Lab(engagement_id, registry), desk=desk,
                           sup=sup, doc=approval_document, monkeypatch=monkeypatch)


class Stand:
    """A sandbox that is a constant, and a proxy that is a record of the call."""

    def __init__(self, stdout=BODY) -> None:
        self.stdout, self.starts, self.runs = stdout, [], []

    def start_egress_proxy(self, **kwargs):
        from tool_gateway.sandbox import ProxyEndpoint
        self.starts.append(kwargs)
        return ProxyEndpoint(container_id="c", name="n", url="http://10.94.0.2:3128",
                             tool_side=tuple(kwargs["tool_side"]),
                             target_side=tuple(kwargs["target_side"]))

    def run(self, **kwargs):
        from tool_gateway.sandbox import SandboxResult
        self.runs.append(kwargs)
        return SandboxResult(0, self.stdout, "", False, 0.1,
                             tuple(kwargs.get("network_allowlist") or ()), "stand-in")

    def remove_run_proxy(self, run_id):
        return True

    def remove_network(self, allowlist):
        return None

    def network_absent(self, allowlist):
        return True


def _grant(world, proposal_id, document, signature, *, eid=None, **more):
    from control_plane.api.approvals import grant_approval
    from control_plane.state.db import engagement_scope
    with engagement_scope(eid or world.eid) as conn:
        return grant_approval(conn, engagement_id=eid or world.eid, proposal_id=proposal_id,
                              document=document, signature=signature, **more)


def _dispatch(world, proposal_id, sandbox=None, **more):
    from control_plane.api.approved_dispatch import dispatch_approved
    return dispatch_approved(engagement_id=world.eid, proposal_id=proposal_id,
                             policy=world.sup.policy(), sandbox=sandbox or Stand(), **more)


def _rows(eid, sql, **values):
    with committing_scope(eid) as conn:
        return [dict(row) for row in conn.execute(text(sql), values).mappings()]


def _granted(eid):
    return (_rows(eid, "SELECT approval_id FROM approvals"),
            _rows(eid, "SELECT 1 FROM audit_log WHERE event_type = 'approval.granted'"))


def _refused(world, code, proposal_id, *given, **more):
    from control_plane.api.approvals import ApprovalError
    before = _granted(world.eid), world.sup.stage_of(world.eid, proposal_id)
    with pytest.raises(ApprovalError) as told:
        _grant(world, proposal_id, *given, **more)
    assert told.value.code == code, told.value
    assert (_granted(world.eid), world.sup.stage_of(world.eid, proposal_id)) == before


# -- E: attacks ------------------------------------------------------------------------------------

@pytest.mark.parametrize("name", NAMES)
@pytest.mark.parametrize("given", [(None, None), (b"x", None), (None, b"x")],
                         ids=["neither", "no signature", "no document"])
def test_E1_no_signature_no_approval(name, given, world):
    from control_plane.api.approvals import ApprovalError, grant_approval
    with committing_scope(world.eid) as conn, pytest.raises(ApprovalError) as told:
        grant_approval(conn, engagement_id=name, proposal_id="PROP-0", document=given[0],
                       signature=given[1])
    assert told.value.code == "signature_required"


def test_E1_a_name_is_no_approval(world):
    asked = world.lab.web()
    given = world.desk.signed(world.eid)
    _refused(world, "signature_required", asked, *given, approver="owner")
    assert _grant(world, asked, *given).stage == "approved"


def _late(world):
    now = world.doc._now() + timedelta(hours=25)
    world.monkeypatch.setattr(world.doc, "_now", lambda: now)


def _signers(world, content):
    """The registration names a commit whose signers' file is this; the request comes after it."""
    world.desk.commit({world.doc.ALLOWED_SIGNERS: content})
    world.desk.again(world.eid, commit=world.desk._git("rev-parse", "HEAD").strip(),
                     request=f"decisions/{uuid.uuid4().hex}.request")
    return world.desk.signed(world.eid)


def _other_key(world, document, _signature):
    return document, world.sup.sign(document, name="another")


def _other_namespace(world, document, _signature):
    return document, world.sup.sign(document, namespace="file")


#: Two proposals wait, dns first and web second; the second is the one asked for.
WRONG = {
    "altered": (("APPROVE", "UNDECIDED"), lambda w, d, s: (
        d.replace(b"decision: UNDECIDED", b"decision: APPROVE"), s), "signature_invalid"),
    "another namespace": ((), _other_namespace, "signature_invalid"),
    "another key": ((), _other_key, "signature_invalid"),
    "no signers": ((), lambda w, d, s: _signers(w, b""), "allowed_signers_refused"),
    "two signers": ((), lambda w, d, s: _signers(
        w, w.sup.signers_line() + w.sup.signers_line("another")), "allowed_signers_refused"),
    "no ssh-keygen": ((), lambda w, d, s: (
        w.monkeypatch.setattr(w.doc, "SSH_KEYGEN", "/nonexistent/ssh-keygen"), (d, s))[1],
        "signature_invalid"),
    "denied": (("APPROVE", "DENY"), None, "decision_is_not_approve"),
    "undecided": (("APPROVE", "UNDECIDED"), None, "decision_is_not_approve"),
    "late": ((), lambda w, d, s: (_late(w), (d, s))[1], "document_expired"),
    "one more": ((), lambda w, d, s: (w.lab.scan(), (d, s))[1], "document_differs"),
    "target": ((), lambda w, d, s: (w.sup.change(
        w.eid, "UPDATE action_proposals SET target = jsonb_set(target, '{path}', '\"/admin\"') "
        "WHERE action = 'web.get'"), (d, s))[1], "document_differs"),
}


@pytest.mark.parametrize("what", WRONG)
def test_E2_only_what_was_signed_is_approved(what, world):
    """And F: nothing is consumed."""
    world.lab.dns()
    asked = world.lab.web()
    words, change, code = WRONG[what]
    given = world.desk.signed(world.eid, *words)
    with world.monkeypatch.context() as undone:
        patched = world.monkeypatch
        world.monkeypatch = undone
        given = change(world, *given) if change else given
        _refused(world, code, asked, *given)
        world.monkeypatch = patched
    if "signers" in what:
        _signers(world, world.sup.signers_line())
    assert _grant(world, asked, *world.desk.signed(world.eid)).stage == "approved"


def test_E2_a_proposal_the_document_lacks_and_another_engagements(world, engagement_factory):
    other, registry = engagement_factory()
    lab = world.sup.Lab(other, registry)
    theirs, mine = lab.web(), world.lab.web()
    world.desk.register(other)
    given = world.desk.signed(other)
    own = world.desk.signed(world.eid)
    _refused(world, "document_differs", mine, *given)
    more = world.lab.scan()
    _refused(world, "proposal_not_in_document", more, *own)
    assert _grant(world, theirs, *given, eid=other).stage == "approved"


def test_E3_one_document(world):
    first, second = world.lab.dns(), world.lab.web()
    one = world.desk.signed(world.eid)
    two = world.desk.signed(world.eid)
    _refused(world, "document_differs", first, *one)      # the committed request is the other
    _grant(world, first, *two)
    three = world.desk.signed(world.eid)
    _refused(world, "document_already_used", second, *three)
    assert len(_granted(world.eid)[0]) == 1


def test_E3_two_at_the_same_moment(world):
    """Two registrations of the request's place, two documents, two proposals: the second waits for
    the first to end, and then finds it."""
    from control_plane.api.approvals import ApprovalError, grant_approval
    from control_plane.state.db import engagement_scope
    first, second = world.lab.dns(), world.lab.web()
    one = world.desk.signed(world.eid)
    told, asked = [], threading.Event()

    def other():
        asked.set()
        try:
            told.append(_grant(world, second, *two))
        except ApprovalError as exc:
            told.append(exc.code)

    with engagement_scope(world.eid) as conn:
        grant_approval(conn, engagement_id=world.eid, proposal_id=first, document=one[0],
                       signature=one[1])
        two = world.desk.signed(world.eid)
        waiting = threading.Thread(target=other)
        waiting.start()
        asked.wait(10)
        time.sleep(1.5)
        assert told == [], "it did not wait for the one that had begun"
    waiting.join(30)
    assert told == ["document_already_used"]


def _written(world, proposal_id, snapshot):
    """What whoever can write as the application can do: a row, and the stage."""
    approval_id = f"APPR-{uuid.uuid4().hex[:10]}"
    with committing_scope(world.eid) as conn:
        conn.execute(text("""
            INSERT INTO approvals (approval_id, engagement_id, proposal_id, action_class, resource,
                constraints, valid_until, approved_by, approved_scope, snapshot)
            SELECT :a, engagement_id, proposal_id, action, :r, CAST(:c AS jsonb),
                   now() + interval '1 hour', 'owner', 'this_proposal_only', CAST(:s AS jsonb)
            FROM action_proposals WHERE proposal_id = :p
        """), {"a": approval_id, "p": proposal_id, "s": json.dumps(snapshot["snapshot"]),
               "r": snapshot["resource"],
               "c": json.dumps(snapshot["constraints"])})
        conn.execute(text("UPDATE action_proposals SET pipeline_stage = 'approved', "
                          "stage_detail = :a WHERE proposal_id = :p"),
                     {"a": approval_id, "p": proposal_id})
    return approval_id


def _true_row(world, proposal_id, given):
    """The row a right approval writes, taken without leaving it there."""
    from control_plane.api.approvals import grant_approval
    from control_plane.state.db import engagement_scope
    with engagement_scope(world.eid) as conn:
        grant_approval(conn, engagement_id=world.eid, proposal_id=proposal_id, document=given[0],
                       signature=given[1])
        row = dict(conn.execute(text("SELECT snapshot, constraints, resource FROM approvals "
                                     "WHERE proposal_id = :p"), {"p": proposal_id})
                   .mappings().one())
        conn.rollback()
    return row


def _in_document(**changed):
    return lambda snapshot: {**snapshot, "document": {**snapshot["document"], **changed}}


def _in_execution(**changed):
    return lambda snapshot: {**snapshot, "execution": {**snapshot["execution"], **changed}}


FORGED = {
    "no document": (None, lambda s: {k: v for k, v in s.items() if k != "document"},
                    "signature_required"),
    "no signature": (None, _in_document(signature=None), "signature_required"),
    "an empty one": (None, _in_document(signature=""), "signature_invalid"),
    "altered": (("APPROVE", "UNDECIDED"), lambda s: _in_document(text=s["document"]["text"].replace(
        "decision: UNDECIDED", "decision: APPROVE"))(s), "signature_invalid"),
    "denied": (("APPROVE", "DENY"), None, "decision_is_not_approve"),
    "undecided": (("APPROVE", "UNDECIDED"), None, "decision_is_not_approve"),
    "another network": (None, _in_execution(web_target_network="10.82.0.0/16"),
                        "execution_values_changed"),
    "another image": (None, _in_execution(image="sha256:" + "0" * 64), "execution_values_changed"),
    "no execution values": (None, lambda s: {k: v for k, v in s.items() if k != "execution"},
                            "execution_values_changed"),
}


@pytest.mark.parametrize("what", FORGED)
def test_E4_a_row_is_not_an_approval(what, world):
    """Written around grant_approval; the dispatch asks for the signature again."""
    world.lab.dns()
    asked = world.lab.web()
    words, change, code = FORGED[what]
    row = _true_row(world, asked, world.desk.signed(world.eid))
    if words:
        document, signature = world.desk.signed(world.eid, *words)
        row["snapshot"] = _in_document(
            text=document.decode(), signature=signature.decode())(row["snapshot"])
    if change:
        row["snapshot"] = change(row["snapshot"])
    _written(world, asked, row)
    sandbox = Stand()
    outcome = _dispatch(world, asked, sandbox)
    assert (outcome.decision, outcome.failure) == ("DENY", "approval_revalidation_failed")
    assert outcome.deny_reasons == (code,), outcome
    assert world.sup.stage_of(world.eid, asked) == (
        "closed", f"approval_revalidation_failed:{code}")
    assert _rows(world.eid, "SELECT 1 FROM capabilities") == []
    assert sandbox.runs == sandbox.starts == []


def test_E4_another_proposals_document(world):
    """A right document of the same request, whose block of this proposal is another now."""
    world.lab.dns()
    asked = world.lab.web()
    row = _true_row(world, asked, world.desk.signed(world.eid))
    world.sup.change(world.eid, "UPDATE action_proposals SET reason = 'another' "
                     "WHERE proposal_id = :p", p=asked)
    _written(world, asked, row)
    outcome = _dispatch(world, asked)
    assert outcome.deny_reasons == ("document_differs",), outcome


def test_E4_a_row_changed_while_it_was_looked_at(world):
    """What will run was read before the check; the row the check reads is put back meanwhile."""
    from control_plane.api import approved_dispatch
    asked = world.lab.web()
    _grant(world, asked, *world.desk.signed(world.eid))
    real = approved_dispatch._document_refusal
    world.monkeypatch.setattr(approved_dispatch, "_document_refusal", lambda eid, proposal, kept:
                              real(eid, {**proposal, "target": {**proposal["target"],
                                                                "path": "/admin"}}, kept))
    sandbox = Stand()
    outcome = _dispatch(world, asked, sandbox)
    assert outcome.deny_reasons == ("target_changed",) and sandbox.runs == []


def test_E4_the_row_a_right_approval_writes_does_run(world):
    """The control of E4: written the same way, unchanged."""
    world.lab.dns()
    asked = world.lab.web()
    _written(world, asked, _true_row(world, asked, world.desk.signed(world.eid)))
    assert _dispatch(world, asked).executed


def test_E5_no_longer_than_the_document(world):
    world.desk.again(world.eid, valid_for_seconds=3600)
    asked = world.lab.web()
    document, signature = world.desk.signed(world.eid)
    _grant(world, asked, document, signature, valid_for_seconds=7 * 24 * 3600)
    (row,) = _rows(world.eid, "SELECT valid_until, snapshot FROM approvals")
    until = document.decode().split("\nnot valid after: ")[1].split("\n")[0]
    assert row["valid_until"].strftime(world.doc._TIME) == until
    assert row["valid_until"].isoformat() == row["snapshot"]["document"]["not_valid_after"]


def test_E5_as_short_as_asked(world):
    asked = world.lab.web()
    before = world.doc._now()
    _grant(world, asked, *world.desk.signed(world.eid), valid_for_seconds=60)
    (row,) = _rows(world.eid, "SELECT valid_until FROM approvals")
    assert timedelta(0) < row["valid_until"] - before < timedelta(seconds=90)


def test_E5_after_its_time_it_is_not_dispatched(world):
    asked = world.lab.web()
    _grant(world, asked, *world.desk.signed(world.eid))
    _late(world)
    sandbox = Stand()
    outcome = _dispatch(world, asked, sandbox)
    assert outcome.deny_reasons == ("document_expired",) and sandbox.runs == []


def test_E6_who_approved(world):
    import hashlib
    asked = world.lab.web()
    document, signature = world.desk.signed(world.eid)
    outcome = _grant(world, asked, document, signature)
    signer, sha256 = world.sup.signer(), hashlib.sha256(document).hexdigest()
    assert signer.startswith("owner SHA256:")
    (row,) = _rows(world.eid, "SELECT approved_by, approved_scope, snapshot FROM approvals")
    kept = row["snapshot"]["document"]
    assert (row["approved_by"], row["approved_scope"]) == (signer, "this_proposal_only")
    assert (kept["text"], kept["signature"], kept["sha256"]) == (
        document.decode(), signature.decode(), sha256)
    (audited,) = _rows(world.eid, "SELECT actor, payload FROM audit_log "
                                  "WHERE event_type = 'approval.granted'")
    assert audited["actor"] == signer
    assert (audited["payload"]["document_sha256"], audited["payload"]["approval_id"]) == (
        sha256, outcome.approval_id)


# -- H: what it runs with --------------------------------------------------------------------------

def _fetched_for_real(world):
    """A web.get the policy allowed, run by a stand-in: evidence with its artifact."""
    from agents.base_agent import ProposedAction
    from agents.fake.adversarial_fake_reviewer import HonestFakeReviewer
    from control_plane.api.function_api import propose_action
    from control_plane.orchestrator.run_proxy import RunProxy
    from tests.task_support import attach_task
    sup = world.sup
    outcome = propose_action(
        engagement_id=world.eid, reviewer=HonestFakeReviewer(), policy=sup.policy(),
        agent_id="worker-1", sandbox=Stand(),
        egress_proxy=RunProxy(tool_network=sup.TOOL_NET, target_network=sup.TARGET_NET),
        proposal=attach_task(world.eid, ProposedAction(
            action="web.get", target=sup.ip_target(8080, "/"),
            authorization={"source": "engagement_scope", "scope_object_id": world.lab.net},
            discovery={"source": "explicit_scope", "introduced_by_untrusted": False})))
    assert outcome.evidence_id, outcome
    return outcome.evidence_id


def _ask(world, action):
    """One waiting proposal of the action, and the answer its tool would give."""
    lab, sup = world.lab, world.sup
    if action == "http.fingerprint":
        return lab.fingerprint(_fetched_for_real(world)), "[]"
    if action == "dns.resolve":
        return lab.dns(), json.dumps({"host": sup.NAME, "a": [sup.HOST]})
    if action == "web.get":
        return lab.web(), BODY
    return (lab.scan() if action == "network.scan" else lab.recon()), "Nmap done: 1 host up"


@pytest.mark.parametrize("action", ["network.scan", "network.recon", "dns.resolve", "web.get",
                                    "http.fingerprint"])
def test_H1_it_runs_with_the_registered_values(action, world):
    sup = world.sup
    asked, answer = _ask(world, action)
    _grant(world, asked, *world.desk.signed(world.eid))
    (row,) = _rows(world.eid, "SELECT snapshot FROM approvals")
    kept, sandbox = row["snapshot"]["execution"], Stand(answer)
    outcome = _dispatch(world, asked, sandbox)
    assert outcome.executed and outcome.run_id, outcome
    (ran,) = sandbox.runs
    assert kept.pop("image") == sup.image_id(world.doc._image_ref(action))
    if action == "dns.resolve":
        assert kept == {"dns_server": sup.DNS_SERVER, "dns_network_allowlist": [sup.DNS_NET]}
        assert list(ran["network_allowlist"]) == [sup.DNS_NET]
        assert any(sup.DNS_SERVER in str(part) for part in ran["command"])
    elif action == "web.get":
        assert kept == {"web_tool_network": sup.TOOL_NET, "web_target_network": sup.TARGET_NET}
        (started,) = sandbox.starts
        assert (list(started["tool_side"]), list(started["target_side"])) == (
            [sup.TOOL_NET], [sup.TARGET_NET])
        assert list(ran["network_allowlist"]) == [sup.TOOL_NET]
    elif action == "http.fingerprint":
        (read,) = _rows(world.eid, "SELECT e.evidence_id, e.raw_sha256 FROM evidence e JOIN "
                        "tool_runs r USING (run_id) JOIN capabilities c USING (capability_id) "
                        "WHERE c.action = 'web.get'")
        assert kept == {"source_evidence_id": read["evidence_id"],
                        "source_raw_sha256": read["raw_sha256"]}
        assert ran["no_network"] is True and sandbox.starts == []
    else:
        assert kept == {}
        assert list(ran["network_allowlist"]) == [sup.RANGE]


# Not in the block above: found after commit A, by reading the way from the call to the container
# for the review layer. Plan item 302 says so.
@pytest.mark.parametrize("again", ["dispatch_approved", "with the caller's network",
                                   "propose_action"])
def test_H6_left_between_the_issue_and_the_dispatch_it_runs_for_nobody(again, world):
    """The process ends after the capability is committed. Whoever asks next has verified nothing:
    before, the proposal ran for them, with the network they gave."""
    from agents.fake.adversarial_fake_reviewer import HonestFakeReviewer
    from control_plane.api import function_api
    sup, key = world.sup, "the-same-request"
    asked = world.lab.dns()
    _grant(world, asked, *world.desk.signed(world.eid))
    with committing_scope(world.eid) as conn:
        conn.execute(text("UPDATE action_proposals SET request_idempotency_key = :k "
                          "WHERE proposal_id = :p"), {"k": key, "p": asked})

    def ends(*_args, **_kwargs):
        raise KeyboardInterrupt("the process ends here")

    with world.monkeypatch.context() as patch, pytest.raises(KeyboardInterrupt):
        patch.setattr(function_api, "_dispatch", ends)
        _dispatch(world, asked, Stand())
    assert sup.stage_of(world.eid, asked) == ("capability_issued", None)

    sandbox = Stand(json.dumps({"host": sup.NAME, "a": [sup.HOST]}))
    if again == "propose_action":
        (row,) = _rows(world.eid, "SELECT action, target, \"authorization\", discovery "
                       "FROM action_proposals")
        from agents.base_agent import ProposedAction
        outcome = function_api.propose_action(
            engagement_id=world.eid, proposal=ProposedAction(**row), reviewer=HonestFakeReviewer(),
            policy=sup.policy(), agent_id="w", sandbox=sandbox, network_allowlist=["10.0.0.0/8"],
            idempotency_key=key)
    else:
        given = {} if again == "dispatch_approved" else {"network_allowlist": ["10.0.0.0/8"]}
        outcome = _dispatch(world, asked, sandbox, **given)
    assert outcome.proposal_id == asked
    assert (outcome.executed, outcome.failure) == (False, "approval_not_revalidated")
    assert sandbox.runs == sandbox.starts == []
    assert _rows(world.eid, "SELECT 1 FROM tool_runs") == []
    assert sup.stage_of(world.eid, asked) == ("capability_issued", None)


GIVEN = {"network_allowlist": ["10.82.0.0/24"], "proxy_url": "http://10.94.0.2:3128",
         "ca_cert_pem": "x", "proxy_cert_spki": "x"}


@pytest.mark.parametrize("name", GIVEN)
@pytest.mark.parametrize("action", ["dns.resolve", "web.get", "http.fingerprint"])
def test_H2_the_caller_gives_none_of_them(action, name, world):
    asked, answer = _ask(world, action)
    approved = _grant(world, asked, *world.desk.signed(world.eid))
    sandbox = Stand(answer)
    outcome = _dispatch(world, asked, sandbox, **{name: GIVEN[name]})
    assert outcome.failure == "caller_values_refused" and not outcome.executed
    assert sandbox.runs == sandbox.starts == []
    assert world.sup.stage_of(world.eid, asked) == ("approved", approved.approval_id)
    assert _dispatch(world, asked, sandbox).executed


@pytest.mark.parametrize("action,given", [
    ("network.scan", {}), ("network.recon", {}),
    ("dns.resolve", {"network_allowlist": ["10.92.0.0/29"]}),
    ("web.get", {"egress_proxy": ("10.94.0.0/29", "10.82.0.0/24")}),
    ("http.fingerprint", {}),
])
def test_H3_the_loop_gives_what_it_gave(action, given, monkeypatch):
    """What reaches propose_action when the policy allows: held before the change and after it."""
    from agents.base_agent import ProposedAction
    from control_plane.orchestrator.run_proxy import RunProxy
    from harness import loop_adapter
    from harness.optional_actions import OptionalActions
    from tool_gateway import registry
    from tool_gateway.sandbox import DockerSandbox
    kind, value = ("fqdn", "a.example") if action == "dns.resolve" else ("ip", "10.82.0.10")
    carried = ProposedAction(
        action=action, target={"logical_identity": {"type": kind, "value": value}, "x": "y"},
        authorization={}, discovery={}, task_id="TASK-1")
    seen = []
    monkeypatch.setattr(loop_adapter, "propose_action", lambda **kwargs: seen.append(kwargs))
    sandbox, reviewer, policy = DockerSandbox(), object(), object()
    adapter = loop_adapter.LoopAdapter(
        enrolment=SimpleNamespace(), supervisor=SimpleNamespace(),
        worker=SimpleNamespace(agent_id="worker-1"), reviewer=reviewer, sandbox=sandbox,
        objective="o", window_limit=25, actor="harness", optional_actions=OptionalActions(
            names=("dns.resolve", "web.get", "http.fingerprint"), dns_server="10.92.0.3",
            dns_network_allowlist=("10.92.0.0/29",), web_ports=(8080,),
            web_tool_network="10.94.0.0/29", web_target_network="10.82.0.0/24"))
    adapter._sources["TASK-1"] = "HTTP-1"
    adapter._tasks["TASK-1"] = object()
    adapter.propose("ENG-TEST-none", "TASK-1", carried, policy, "key")
    (got,) = seen
    more = {"dns.resolve": {"dns_server": "10.92.0.3"},
            "http.fingerprint": {"source_evidence_id": "HTTP-1"}}.get(action, {})
    proposal, used = got.pop("proposal"), got.pop("sandbox")
    assert proposal.target == {**carried.target, **more}
    assert (proposal.action, proposal.task_id) == (action, "TASK-1")
    image = getattr(registry.adapter_for(action), "IMAGE", None) or sandbox.image
    assert used.image == image and (used is sandbox) == (image == sandbox.image)
    expected = {"engagement_id": "ENG-TEST-none", "reviewer": reviewer, "policy": policy,
                "agent_id": "worker-1", "actor": "harness", "idempotency_key": "key", **given}
    if "egress_proxy" in given:
        expected["egress_proxy"] = RunProxy(tool_network=given["egress_proxy"][0],
                                            target_network=given["egress_proxy"][1])
    assert got == expected


@pytest.mark.parametrize("what,code", [
    ("target network", "document_differs"), ("tool network", "document_differs"),
    ("nameserver", "execution_values_changed"), ("dns network", "document_differs"),
    ("image", "execution_values_changed")])
def test_H4_registered_otherwise_since(what, code, world):
    dns, web = world.lab.dns(), world.lab.web()
    given = world.desk.signed(world.eid)
    asked = dns if what in ("nameserver", "dns network") else web
    _grant(world, asked, *given)
    if what == "image":
        world.monkeypatch.setattr(world.doc, "local_image_id", lambda ref: "sha256:" + "1" * 64)
    else:
        world.desk.again(world.eid, **{
            "target network": {"web_target_network": "10.82.0.0/25"},
            "tool network": {"web_tool_network": "10.94.0.8/29"},
            "nameserver": {"dns_server": "10.92.0.4"},
            "dns network": {"dns_network_allowlist": ("10.92.0.0/28",)}}[what])
    sandbox = Stand()
    outcome = _dispatch(world, asked, sandbox)
    assert outcome.failure == "approval_revalidation_failed"
    assert outcome.deny_reasons == (code,), outcome
    assert sandbox.runs == sandbox.starts == []


@pytest.mark.parametrize("action", ["dns.resolve", "web.get", "http.fingerprint"])
def test_H5_in_the_actions_own_image(action, world):
    from control_plane.api import approved_dispatch
    from tool_gateway import registry
    from tool_gateway.sandbox import DockerSandbox
    asked, _ = _ask(world, action)
    _grant(world, asked, *world.desk.signed(world.eid))
    seen = []
    world.monkeypatch.setattr(approved_dispatch.fa, "_drive", lambda run, _pid: seen.append(run))
    for sandbox in (None, DockerSandbox()):
        approved_dispatch.dispatch_approved(engagement_id=world.eid, proposal_id=asked,
                                            policy=world.sup.policy(), sandbox=sandbox)
    image = getattr(registry.adapter_for(action), "IMAGE", None) or DockerSandbox().image
    assert [run.sandbox.image for run in seen] == [image] * 2


# -- I: several decisions --------------------------------------------------------------------------

def test_I1_approved_denied_undecided(world):
    from control_plane.api.approvals import deny_approval, list_pending_approvals
    approved, denied, undecided = world.lab.dns(), world.lab.web(), world.lab.scan()
    given = world.desk.signed(world.eid, "APPROVE", "DENY", "UNDECIDED")
    _grant(world, approved, *given)
    for other in (denied, undecided):
        _refused(world, "decision_is_not_approve", other, *given)
    with committing_scope(world.eid) as conn:
        deny_approval(conn, engagement_id=world.eid, proposal_id=denied, denier="owner")
    answer = json.dumps({"host": world.sup.NAME, "a": [world.sup.HOST]})
    assert _dispatch(world, approved, Stand(answer)).executed
    for other in (denied, undecided):
        sandbox = Stand()
        assert not _dispatch(world, other, sandbox).executed and sandbox.runs == []
    assert world.sup.stage_of(world.eid, denied) == ("closed", "approval_denied")
    assert world.sup.stage_of(world.eid, undecided) == ("awaiting_approval", None)
    with committing_scope(world.eid) as conn:
        assert [row["proposal_id"] for row in
                list_pending_approvals(conn, engagement_id=world.eid)] == [undecided]


def test_I2_it_goes_on_after_a_break(world):
    from control_plane.api import function_api
    first, second = world.lab.web(), world.lab.scan()
    given = world.desk.signed(world.eid)
    _grant(world, first, *given)

    def broken(*args, **kwargs):
        raise RuntimeError("it stopped here")

    with world.monkeypatch.context() as patched:
        patched.setattr(function_api, "issue_capability", broken)
        with pytest.raises(RuntimeError):
            _dispatch(world, first)
    assert world.sup.stage_of(world.eid, first)[0] == "approved"
    assert _dispatch(world, first).executed
    _grant(world, second, *given)
    assert _dispatch(world, second, Stand("Nmap done: 1 host up")).executed


def test_I3_two_of_one_effect(world):
    first, second = world.lab.scan(), world.lab.scan()
    given = world.desk.signed(world.eid)
    for asked in (first, second):
        _grant(world, asked, *given)
    sandbox = Stand("Nmap done: 1 host up")
    ran, again = _dispatch(world, first, sandbox), _dispatch(world, second, sandbox)
    assert ran.executed and len(sandbox.runs) == 1
    assert again.run_id == ran.run_id
    assert world.sup.stage_of(world.eid, second)[0] in ("recorded", "closed")


def test_I4_what_comes_later_is_nothing_to_the_dispatch(world):
    asked = world.lab.web()
    _grant(world, asked, *world.desk.signed(world.eid))
    world.lab.scan()
    assert _dispatch(world, asked).executed


# -- J: the entrances ------------------------------------------------------------------------------

def _all_approvals():
    from control_plane.state.db import get_engine
    with get_engine().connect() as conn:
        return conn.execute(text("SELECT count(*) FROM audit_log WHERE event_type LIKE "
                                 "'approval.%'")).scalar_one()


@pytest.mark.parametrize("name", NAMES)
def test_J1_the_command(name, db_available, capsys):
    _new()
    from scripts import approvals as command
    before = _all_approvals()
    assert command.main(["--engagement", name, "approve", "PROP-0", "--by", "owner", "--scope",
                         "this_proposal_only"]) == 2
    out = capsys.readouterr()
    assert out.err.startswith("refused: signature_required") and out.out == ""
    assert _all_approvals() == before


@pytest.mark.parametrize("name", NAMES)
def test_J1_the_web_console(name, db_available):
    _new()
    from fastapi.testclient import TestClient

    from control_plane.web.app import app
    before = _all_approvals()
    told = TestClient(app).post(
        f"/api/engagements/{name}/approvals/PROP-0/approve",
        json={"approver": "owner", "approved_scope": "this_proposal_only"})
    assert told.status_code == 409 and told.json()["detail"].startswith("signature_required")
    assert _all_approvals() == before


def test_J1_the_operator_console(db_available):
    """It takes no other engagement than a simulation's (its own table's S13)."""
    _new()
    from tests import test_d69_ui1 as ui1
    client = ui1._client()
    before = _all_approvals()
    told = client.post(f"/api/engagements/{NAMES[1]}/approvals/PROP-0123456789/approve",
                       json={"approved_scope": "this_proposal_only", "valid_for_seconds": 600},
                       headers={ui1.TOKEN_HEADER: ui1.TOKEN})
    assert told.status_code == 409, told.text
    assert told.json()["detail"].startswith("signature_required")
    assert _all_approvals() == before


def test_J1_a_waiting_proposal_through_each(world):
    """Not only an unknown one: what waits is still waiting after all three were asked."""
    from fastapi.testclient import TestClient

    from control_plane.web.app import app
    from scripts import approvals as command
    asked = world.lab.web()
    assert command.main(["--engagement", world.eid, "approve", asked]) == 2
    assert TestClient(app).post(
        f"/api/engagements/{world.eid}/approvals/{asked}/approve",
        json={"approver": "owner", "approved_scope": "this_proposal_only"}).status_code == 409
    assert world.sup.stage_of(world.eid, asked) == ("awaiting_approval", None)
    assert _granted(world.eid) == ([], [])


def test_J2_nothing_given_can_replace_the_signers():
    """The two functions take a document and a signature and nothing about who may sign; the module
    texts read no environment and know no exempt name."""
    _new()
    from control_plane.api import (
        approval_document,
        approval_registration,
        approvals,
        approved_dispatch,
        execution_parameters,
    )
    assert list(inspect.signature(approvals.grant_approval).parameters) == [
        "conn", "engagement_id", "proposal_id", "document", "signature", "approved_scope",
        "valid_for_seconds", "approver"]
    assert list(inspect.signature(approved_dispatch.dispatch_approved).parameters) == [
        "engagement_id", "proposal_id", "policy", "actor", "sandbox", "network_allowlist",
        "execution_context", "proxy_url", "ca_cert_pem", "proxy_cert_spki"]
    for module in (approval_document, approval_registration, approvals, approved_dispatch,
                   execution_parameters):
        tree = ast.parse(Path(module.__file__).read_text())
        for node in ast.walk(tree):
            if isinstance(node, ast.Attribute):
                assert node.attr not in ("environ", "getenv", "environb"), module.__name__
            if isinstance(node, (ast.Import, ast.ImportFrom)):
                assert "os" not in [alias.name for alias in node.names], module.__name__
            if isinstance(node, ast.Constant) and isinstance(node.value, str):
                # the seventh laboratory shadow's registration (plan item 314); restored when
                # it is emptied
                registered = module is approval_registration and node.value in (
                    "ENG-SHADOW-LAB-7-1", "ENG-SHADOW-LAB-7-2", "ENG-SHADOW-LAB-7-3")
                assert registered or "ENG-" not in node.value, (
                    module.__name__, node.value[:60])


def test_J3_the_page_says_why():
    _new()
    page = (REPO / "operator_console/static/index.html").read_text()
    button = page.split('id="approve"')[1].split(">")[0]
    assert " disabled" in button and "signature_required" in page
    script = (REPO / "operator_console/static/app.js").read_text()
    assert '"/approve"' not in script and "/approve`" not in script


# -- R: revoking -----------------------------------------------------------------------------------

def _revoke(world, proposal_id, *, eid=None, revoker="owner", **more):
    from control_plane.api.approvals import revoke_approval
    with committing_scope(eid or world.eid) as conn:
        return revoke_approval(conn, engagement_id=eid or world.eid, proposal_id=proposal_id,
                               revoker=revoker, **more)


def test_R1_revoked_and_finished(world):
    from control_plane.api.approvals import list_pending_approvals
    asked = world.lab.web()
    given = world.desk.signed(world.eid)
    approved = _grant(world, asked, *given)
    assert _revoke(world, asked, reason="a mistake") == approved.approval_id
    assert world.sup.stage_of(world.eid, asked) == ("closed", "approval_revoked")
    (row,) = _rows(world.eid, "SELECT revoked FROM approvals")
    assert row["revoked"] is True
    (audited,) = _rows(world.eid, "SELECT actor, payload FROM audit_log "
                                  "WHERE event_type = 'approval.revoked'")
    assert (audited["actor"], audited["payload"]["reason"]) == ("owner", "a mistake")
    with committing_scope(world.eid) as conn:
        assert list_pending_approvals(conn, engagement_id=world.eid) == []
    sandbox = Stand()
    outcome = _dispatch(world, asked, sandbox)
    assert not outcome.executed and sandbox.runs == [] and outcome.failure == "approval_revoked"
    from control_plane.api.approvals import ApprovalError
    with pytest.raises(ApprovalError):
        _grant(world, asked, *given)
    assert world.sup.stage_of(world.eid, asked) == ("closed", "approval_revoked")


def test_R2_only_what_is_approved_and_not_begun(world, engagement_factory):
    from control_plane.api.approvals import ApprovalError, deny_approval
    other, registry = engagement_factory()
    ran, waits, denied = world.lab.web(), world.lab.scan(), world.lab.recon()
    given = world.desk.signed(world.eid)
    _grant(world, ran, *given)
    with pytest.raises(ApprovalError):
        _revoke(world, ran, eid=other)
    with pytest.raises(ApprovalError):
        _revoke(world, ran, revoker="")
    assert _dispatch(world, ran).executed
    with committing_scope(world.eid) as conn:
        deny_approval(conn, engagement_id=world.eid, proposal_id=denied, denier="owner")
    before = {pid: world.sup.stage_of(world.eid, pid) for pid in (ran, waits, denied)}
    for proposal_id in (ran, waits, denied, "PROP-0"):
        with pytest.raises(ApprovalError):
            _revoke(world, proposal_id)
    assert {pid: world.sup.stage_of(world.eid, pid) for pid in (ran, waits, denied)} == before
    assert [row["revoked"] for row in _rows(world.eid, "SELECT revoked FROM approvals")] == [False]
    assert _rows(world.eid, "SELECT 1 FROM audit_log WHERE event_type = 'approval.revoked'") == []


def test_R3_the_command(world, capsys):
    from scripts import approvals as command
    asked = world.lab.web()
    assert command.main(["--engagement", world.eid, "revoke", asked, "--by", "owner"]) == 2
    assert capsys.readouterr().err.startswith("refused: ")
    _grant(world, asked, *world.desk.signed(world.eid))
    assert command.main(["--engagement", world.eid, "revoke", asked, "--by", "owner",
                         "--reason", "x"]) == 0
    assert world.sup.stage_of(world.eid, asked) == ("closed", "approval_revoked")
