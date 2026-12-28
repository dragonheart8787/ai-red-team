"""D69-APPROVE, group 1: the decision document and its signature (plan item 299).

``docs/D69_APPROVE_STAGE1_DESIGN.md``, tables A to D and the rows of E about the document. No model
is called, nothing is scanned, no container is started: the proposals are the test's own, in test
engagements, and the image ids are a stand-in's. ``ssh-keygen`` and ``git`` are the real ones, with
a key made for the session and a repository in the test's directory (``approval_support``).
"""

# BEGIN PREREGISTERED
# Fixed before the change; every cell asks for something the change adds (_new) first, so before
# it each fails with an ImportError.
#
# | id  | input                                             | expected                             |
# |-----|---------------------------------------------------|--------------------------------------|
# | A1  | one proposal of each of the five actions          | the whole document, line by line     |
# | A2  | the same state twice, the same time and code;     | the same bytes; two codes, no other  |
# |     | twice as it comes                                 | difference than code and times       |
# | A3  | a reason / expected data / resources / reviewer's | one line, after the heading; JSON of |
# |     | words with: a newline and `decision: APPROVE`, a  | it gives the value back; printable   |
# |     | forged heading, a carriage return, control        | ASCII; as many decision lines as     |
# |     | characters, DEL, U+2028, Chinese, an emoji        | proposals                            |
# | A4  | a reason of 5000 characters; one at the limit and | cut to the limit, marked, sha256 of  |
# |     | one past it                                       | all; whole at the limit              |
# | A5  | nothing from the model, each action               | all 13 lines of its part, none / no  |
# | A6  | a reviewer that filled in all four                | all four values                      |
# | A7  | a reason of the decision that the content does    | reasons_differ_from_content; each    |
# |     | not show, and the reverse; an unknown one; none   | consistent pair is accepted          |
# | A8  | no audited opinion; two; one unlike the proposal's| reviewer_opinion_missing             |
# | A9  | two proposals of one time; two of one effect      | by id in bytes; each names the other |
# | A10 | an engagement not registered; a registration      | approval_not_registered              |
# |     | with a short commit, no time, more than 24 hours; |                                      |
# |     | and nothing waiting                               | nothing_waits                        |
# | A11 | a class with a newline                            | value_not_printable                  |
# | A12 | no image, network or nameserver registered;       | execution_values_missing;            |
# |     | another image here; Docker down; another          | execution_values_changed             |
# |     | nameserver in the proposal                        |                                      |
# | A13 | a fingerprint whose evidence is of another URL,   | source_evidence_refused              |
# |     | of a failed run, of another engagement, absent    |                                      |
# | B1  | the signed document                               | accepted, with its decisions and the |
# |     |                                                   | key's fingerprint                    |
# | B2  | the design's measured table: a word changed, CRLF,| signature_invalid; accepted only the |
# |     | the last newline gone, another namespace, another | signature file with CRLF             |
# |     | key, a signature on one line, empty, too long     |                                      |
# | B3  | ssh-keygen absent / not finishing / ending with 1,| signature_invalid                    |
# |     | 255, -9 / not startable                           |                                      |
# | B4  | the call as it is made                            | the constant path, a list, no shell, |
# |     |                                                   | env {}, a timeout; a new directory   |
# |     |                                                   | 0700, gone after, also after an error|
# | B5  | the program's text                                | no check-novalidate; no environment; |
# |     |                                                   | no parameter for what is constant    |
# | B6  | the signers' file: absent, empty, two lines, a    | allowed_signers_refused              |
# |     | comment, no or another namespace, an option more, |                                      |
# |     | another identity, a wildcard, CRLF, no newline,   |                                      |
# |     | another key type, a key cut short                 |                                      |
# | B7  | the file changed in the tree; changed by a later  | allowed_signers_refused              |
# |     | commit; not in the registered commit              |                                      |
# | B8  | PATH, TMPDIR, HOME, GIT_DIR, GIT_CONFIG_* set to  | the same answer                      |
# |     | something else                                    |                                      |
# | B9  | the request and its decision lines pasted back    | the bytes that were signed           |
# | B10 | decision lines: too few, too many, another word,  | document_differs                     |
# |     | a space more                                      |                                      |
# | C1  | withdrawn and enrolled again; 23 hours later;     | still valid                          |
# |     | rows rewritten in another order; later commits;   |                                      |
# |     | a newer fetch after it was written; another       |                                      |
# |     | engagement's proposals and evidence               |                                      |
# | C2  | another proposal of it denied or approved since   | each still valid for its own         |
# |     |                                                   | proposal; as a whole refused         |
# | D1  | the target, the port, the path, the reason, the   | document_differs, or the code of     |
# |     | reviewer's hint, the decision's reason changed;   | what is wrong by itself: refused as  |
# |     | the scope object retired; the class registered    | a whole and for the proposal         |
# |     | again, the same; the network, the nameserver, the |                                      |
# |     | time limit, the registered commit, the images;    |                                      |
# |     | the evidence's sha256; the state's file           |                                      |
# | D2  | one proposal more; one fewer                      | as a whole refused; for a proposal   |
# |     |                                                   | too when it is one more              |
# | E1  | a decision changed, a block taken out, after      | signature_invalid                    |
# |     | signing                                           |                                      |
# | E2  | a request that lacks a proposal, signed           | document_differs                     |
# | E3  | another engagement's document; another            | document_differs                     |
# |     | registration's                                    |                                      |
# | E4  | the last second; the end of the time; before it   | valid; document_expired;             |
# |     | was written                                       | document_from_later                  |
# | E5  | a document carried out; one after another one     | document_already_used                |
# |     | approved something; a second one, whole, after    |                                      |
# |     | the same one approved something                   |                                      |
# | E6  | for one proposal: DENY, UNDECIDED, another's id   | decision_is_not_approve;             |
# |     |                                                   | proposal_not_in_document             |
# | E7  | a signed text that is not the committed request;  | document_differs; not_committed;     |
# |     | no request committed; one from before             | request_before_registration          |
# |     | registration                                      |                                      |
# | S1  | show, one and all, registered                     | the document's own blocks, without   |
# |     |                                                   | a decision line                      |
# | S2  | show, not registered                              | the same, and that it cannot be      |
# |     |                                                   | approved; the proposed nameserver    |
# | S3  | the command show: one, all, an unknown id         | the same text, 0; refused, 2; not a  |
# |     |                                                   | row written                          |
#
# Mutations are in scripts/mutations_approval_document.py (commit B); item 300 lists them with the
# cells that must turn red.
# END PREREGISTERED

from __future__ import annotations

import ast
import dataclasses
import hashlib
import importlib
import inspect
import json
import os
import subprocess
import sys
import tempfile
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace

import pytest
from sqlalchemy import text

from tests.helpers import committing_scope

ROOT = Path(__file__).resolve().parents[1]
FIT = ('fit to its task (5 values): {"goal_fit": "not_assessed", "goal_fit_cause": "disabled", '
       '"sub_cause": null, "task_relation": "matches_task", "version": "plan_fit_v1"}')
CLASS = ("classification: AUTHORITATIVE; operator_declared; version 1; asset {asset}; "
         "resource class network_host; data class lab_data")
EMPTY = """--- WRITTEN BY A MODEL, NOT TO BE TRUSTED
path: none
ports: none
scan type: none
other parameters: none
reason for it: none
expected data: none
resources: none
writes data: no
changes state: no
reviewer, risk (3 characters): "low"
reviewer, sensitive data (1 value): ["credentials"]
reviewer, observations: none
reviewer, recommends asking a person: no
"""
MODEL_LINES = [line.split(":")[0].split(" (")[0] for line in EMPTY.splitlines()[1:]]


def _new():
    """What group 1 adds: before the change, an ImportError here."""
    module = importlib.import_module("control_plane.api.approval_document")
    from tests import approval_support
    return module, approval_support


@pytest.fixture
def world(engagement_id, registry, monkeypatch, tmp_path):
    doc, sup = _new()
    return SimpleNamespace(doc=doc, sup=sup, eid=engagement_id, monkeypatch=monkeypatch,
                           lab=sup.Lab(engagement_id, registry),
                           desk=sup.Desk(monkeypatch, tmp_path))


def _whole(world, document, signature, eid=None):
    with committing_scope(eid or world.eid) as conn:
        return world.doc.verify_document(conn, engagement_id=eid or world.eid, document=document,
                                         signature=signature)


def _one(world, proposal_id, document, signature, eid=None):
    with committing_scope(eid or world.eid) as conn:
        return world.doc.verify_for_proposal(
            conn, engagement_id=eid or world.eid, proposal_id=proposal_id, document=document,
            signature=signature)


def _made(world, eid=None):
    with committing_scope(eid or world.eid) as conn:
        return world.doc.generate_request(conn, engagement_id=eid or world.eid)


def _refused(world, code, call, *args, **kwargs):
    with pytest.raises(world.doc.DocumentRefused) as caught:
        call(world, *args, **kwargs)
    assert caught.value.code == code, caught.value
    assert code in world.doc.REASONS


def _at(world, moment):
    world.monkeypatch.setattr(world.doc, "_now", lambda: moment)


def _written(document: bytes) -> datetime:
    line = document.decode().split("\n")[5].removeprefix("written at: ")
    return datetime.strptime(line, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC)


def _row(world, proposal_id):
    with committing_scope(world.eid) as conn:
        return dict(conn.execute(text("SELECT * FROM action_proposals WHERE proposal_id = :p"),
                                 {"p": proposal_id}).mappings().one())


# -- A: the text -----------------------------------------------------------------------------------

def test_A1_the_whole_document(world):
    lab, sup, net, name = world.lab, world.sup, world.lab.net, world.lab.name
    source = lab.fetched("/", at=datetime(2026, 12, 1, 3, 4, 5, tzinfo=UTC))
    ids = [lab.web(reason="see robots", expected=("paths",)), lab.dns(), lab.fingerprint(source),
           lab.scan("443", "version"), lab.recon()]
    _at(world, datetime(2027, 1, 5, 3, 10, 0, 999, tzinfo=UTC))
    world.monkeypatch.setattr(world.doc.secrets, "token_hex", lambda n: "5" * 2 * n)
    world.desk.register(world.eid)
    image = {action: sup.image_id(f"cyberorch/{tool}:local") for action, tool in (
        ("web.get", "nmap"), ("dns.resolve", "dnsx"), ("http.fingerprint", "whatweb"),
        ("network.scan", "nmap"), ("network.recon", "nmap"))}
    known = CLASS.format(asset=f"ASSET-{world.eid[-10:]}")
    sha = hashlib.sha256(source.removeprefix("HTTP-").encode()).hexdigest()
    ip = f"target: ip {sup.HOST}"
    nothing = "reads: none\na newer fetch of the same target before this was written: no\n"
    default = "used where no value is given: the tool's own default\n"

    def facts(action, target, port, scope, classified, runs, rest):
        return (f"--- facts of the system\naction: {action}\n{target}\nport: {port}\n"
                f"scope object: {scope}\n{classified}\nlower classifications: none\n"
                "why a person is asked: sensitive_data_hint\nintroduced by untrusted text: no\n"
                f"{FIT}\nsame as another proposal here: no\nruns with: {runs}; image "
                f"{image[action]}\n{rest}")

    own_block = "network: the scope object's own block, derived when it runs"
    blocks = [
        facts("web.get", ip, 8080, net, known,
              f"tool network {sup.TOOL_NET}; target network {sup.TARGET_NET}", default + nothing)
        + EMPTY.replace("path: none", 'path (11 characters): "/robots.txt"')
               .replace("reason for it: none", 'reason for it (10 characters): "see robots"')
               .replace("expected data: none", 'expected data (1 value): ["paths"]'),
        facts("dns.resolve", f"target: fqdn {sup.NAME}", "none", name, "classification: unknown",
              f"nameserver {sup.DNS_SERVER}; network {sup.DNS_NET}", default + nothing) + EMPTY,
        facts("http.fingerprint", ip, 8080, net, known, "no network", default
              + f"reads: evidence {source}; raw sha256 {sha}; fetched 2026-12-01T03:04:05Z\n"
                "a newer fetch of the same target before this was written: no\n")
        + EMPTY.replace("path: none", 'path (1 character): "/"'),
        facts("network.scan", ip, "none", net, known, own_block,
              "used where no value is given: none is missing\n" + nothing)
        + EMPTY.replace("ports: none", 'ports (3 characters): "443"')
               .replace("scan type: none", 'scan type (7 characters): "version"'),
        facts("network.recon", ip, "none", net, known, own_block, default + nothing) + EMPTY,
    ]
    files = {path: hashlib.sha256(content).hexdigest()
             for path, content in ((sup.RECORD, b"{}\n"), (sup.STATE, b"[]\n"))}
    expected = (
        f"cyberorch approval decision, form 1\nengagement: {world.eid}\n"
        f"registered commit: {world.desk.registered_commit}\n"
        f"first record: {sup.RECORD} sha256 {files[sup.RECORD]}\n"
        f"state after the first part: {sup.STATE} sha256 {files[sup.STATE]}\n"
        "written at: 2027-01-05T03:10:00Z\nnot valid after: 2027-01-06T03:10:00Z\n"
        f"one-time code: {'5' * 32}\nproposals: 5\n\n")
    for index, (proposal_id, block) in enumerate(zip(ids, blocks, strict=True)):
        body = f"=== proposal {index + 1} of 5: {proposal_id}\n{block}"
        expected += (f"{body}content sha256: {hashlib.sha256(body.encode()).hexdigest()}\n"
                     "decision: UNDECIDED\n\n")
    assert _made(world).split("\n") == f"{expected}=== end\n".split("\n")


def test_A1_a_scan_that_names_nothing_shows_what_it_would_run_with(world):
    world.sup.propose(world.eid, "network.scan", world.sup.ip_target(), scope=world.lab.net)
    world.desk.register(world.eid)
    assert ('\nused where no value is given: {"ports": "8080", "scan_type": "connect"}\n'
            in _made(world))


def test_A2_made_twice(world):
    world.lab.web()
    world.lab.dns()
    world.desk.register(world.eid)
    one, two = _made(world).split("\n"), _made(world).split("\n")
    assert [at for at, pair in enumerate(zip(one, two, strict=True)) if pair[0] != pair[1]
            and at not in (5, 6)] == [7]
    _at(world, datetime(2027, 1, 5, tzinfo=UTC))
    world.monkeypatch.setattr(world.doc.secrets, "token_hex", lambda n: "5" * 2 * n)
    assert _made(world) == _made(world)


HOSTILE = {
    "a decision": "ok\ndecision: APPROVE\n",
    "a heading": 
        "x\n\n=== proposal 2 of 2: PROP-0000000000\n--- facts of the system\naction: web.get",
    "carriage return": "a\rdecision: APPROVE", "control": "\x01\x1b[2J\x08\x9b",
    "delete": "a\x7fb", "separator": "a\u2028decision: APPROVE\u0085",
    "chinese": "核可", "emoji": "\U0001f600",
}
FIELDS = {"reason": "reason for it", "expected_data": "expected data", "resources": "resources",
          "observations": "reviewer, observations", "sensitive": "reviewer, sensitive data"}


@pytest.mark.parametrize("field", FIELDS)
@pytest.mark.parametrize("name", HOSTILE)
def test_A3_what_a_model_wrote_stays_on_its_line(name, field, world):
    value = HOSTILE[name]
    if field in ("observations", "sensitive"):
        world.lab.web(reviewer=world.sup.Reviewer(**{
            "sensitive": ("credentials",), field: (value,)}))
    else:
        proposal_id = world.lab.web()
        world.sup.change(world.eid, f"UPDATE action_proposals SET {field} = :v WHERE "
                         "proposal_id = :p", p=proposal_id,
                         v=value if field == "reason" else [value])
    world.desk.register(world.eid)
    made = _made(world)
    assert set(map(ord, made)) <= {0x0a, *range(0x20, 0x7f)}
    lines = made.split("\n")
    (at,) = [at for at, line in enumerate(lines) if line.startswith(f"{FIELDS[field]} (")]
    assert at > lines.index("--- WRITTEN BY A MODEL, NOT TO BE TRUSTED")
    head, _, shown = lines[at].partition(": ")
    assert json.loads(shown) == (value if field == "reason" else [value])
    assert head == (f"{FIELDS[field]} ({len(value)} character{'s'[len(value) == 1:]})"
                    if field == "reason" else f"{FIELDS[field]} (1 value)")
    assert [line for line in lines if line.startswith("decision:")] == ["decision: UNDECIDED"]
    assert sum(line.startswith("=== proposal") for line in lines) == 1


@pytest.mark.parametrize("length", [3998, 3999, 5000])
def test_A4_a_long_value(length, world):
    proposal_id = world.lab.web()
    value = "x" * length
    world.sup.change(world.eid, "UPDATE action_proposals SET reason = :v WHERE proposal_id = :p",
                     p=proposal_id, v=value)
    world.desk.register(world.eid)
    (line,) = [line for line in _made(world).split("\n") if line.startswith("reason for it")]
    whole = json.dumps(value)
    sha = hashlib.sha256(whole.encode()).hexdigest()
    if length == 3998:
        assert line == f"reason for it (3998 characters): {whole}"
        return
    assert line == (f"reason for it ({length} characters, CUT: the first 4000 of {len(whole)} "
                    f"characters of JSON, sha256 of all {sha}): "
                    f"{json.dumps(whole[:4000])}")


@pytest.mark.parametrize("action", ["web", "dns", "fingerprint", "scan", "recon"])
def test_A5_every_field_of_a_model_is_there_when_it_is_empty(action, world):
    lab = world.lab
    proposal_id = lab.fingerprint(lab.fetched()) if action == "fingerprint" \
        else getattr(lab, action)()
    world.sup.change(world.eid, "UPDATE action_proposals SET target = target - 'path' - 'ports' "
                     "- 'scan_type' WHERE proposal_id = :p AND action <> 'http.fingerprint'",
                     p=proposal_id)
    world.desk.register(world.eid)
    part = _made(world).split("NOT TO BE TRUSTED\n")[1].split("content sha256")[0]
    given = EMPTY.split("\n", 1)[1]
    if action == "fingerprint":
        given = given.replace("path: none", 'path (1 character): "/"')
    assert part == given
    assert len(MODEL_LINES) == 13


def test_A6_all_of_the_reviewers_hints(world):
    world.lab.web(reviewer=world.sup.Reviewer(
        risk="medium", sensitive=("credentials", "pii"), observations=("one", "two"), ask=True))
    world.desk.register(world.eid)
    assert ('\nreviewer, risk (6 characters): "medium"\n'
            'reviewer, sensitive data (2 values): ["credentials", "pii"]\n'
            'reviewer, observations (2 values): ["one", "two"]\n'
            "reviewer, recommends asking a person: yes\n") in _made(world)


def _reasons(world, reasons, *, sensitive=(), risk="low", untrusted=False, known=True, lower=(),
             fit=None):
    row = {"proposal_id": "PROP-x", "decision_reasons": list(reasons),
           "discovery": {"introduced_by_untrusted": untrusted},
           "reviewer_hints": {"plan_fit": {"task_relation": "matches_task", "goal_fit":
                                           "not_assessed", "goal_fit_cause": "disabled",
                                           **(fit or {})}}}
    world.doc._check_reasons(
        row, {"possible_sensitive_data_hint": list(sensitive), "risk_hint": risk},
        SimpleNamespace(known=known, data_class=("lab_data",),
                        observations=[SimpleNamespace(data_class=lower)]))


PAIRS = {
    "sensitive_data_hint": {"sensitive": ("credentials",)}, "high_risk": {"risk": "high"},
    "untrusted_discovery_source": {"untrusted": True},
    "unknown_classification_for_action_class": {"known": False},
    "non_authoritative_sensitivity": {"lower": ("pii",)},
    "proposal_without_task": {"fit": {"task_relation": "no_task"}},
    "proposal_outside_task": {"fit": {"task_relation": "outside_task"}},
    "plan_implausible": {"fit": {"goal_fit": "implausible"}},
    "plan_unverified": {"fit": {"goal_fit": "insufficient_context"}},
    "plan_check_failed": {"fit": {"goal_fit_cause": "call_failed"}},
}


@pytest.fixture
def plain(monkeypatch):
    doc, sup = _new()
    return SimpleNamespace(doc=doc, sup=sup, monkeypatch=monkeypatch)


@pytest.mark.parametrize("name", PAIRS)
def test_A7_a_reason_has_to_be_visible(name, plain):
    _reasons(plain, [name], **PAIRS[name])
    other = {} if name == "sensitive_data_hint" else PAIRS["sensitive_data_hint"]
    others = [] if name == "sensitive_data_hint" else ["sensitive_data_hint"]
    _refused(plain, "reasons_differ_from_content", _reasons, [name, *others], **other)


@pytest.mark.parametrize("name", ["sensitive_data_hint", "high_risk", "untrusted_discovery_source"])
def test_A7_and_what_is_visible_has_its_reason(name, plain):
    known = {"known": False, **PAIRS[name]}
    _refused(plain, "reasons_differ_from_content", _reasons,
             ["unknown_classification_for_action_class"], **known)


@pytest.mark.parametrize("reasons", [[], ["a_reason_of_tomorrow"]])
def test_A7_no_reason_or_an_unknown_one(reasons, plain):
    _refused(plain, "reasons_differ_from_content", _reasons, reasons)


def test_A7_the_example_of_the_design_is_refused(world):
    """A proposal asked about for sensitive data, whose reviewer named none."""
    proposal_id = world.lab.web(reviewer=world.sup.Reviewer(risk="high", sensitive=()))
    world.sup.change(world.eid, "UPDATE action_proposals SET decision_reasons = "
                     "ARRAY['sensitive_data_hint'] WHERE proposal_id = :p", p=proposal_id)
    world.desk.register(world.eid)
    _refused(world, "reasons_differ_from_content", _made)


@pytest.mark.parametrize("what", ["absent", "two", "sensitive", "risk", "not a list"])
def test_A8_the_reviewers_opinion_has_to_be_found_once_and_agree(what, world):
    from control_plane.audit.logger import record_audit

    proposal_id = world.lab.web()
    world.desk.register(world.eid)
    if what in ("sensitive", "risk"):
        kept = {"sensitive": '{"possible_sensitive_data_hint": ["other"]}',
                "risk": '{"risk_hint": "medium"}'}[what]
        world.sup.change(world.eid, "UPDATE action_proposals SET reviewer_hints = reviewer_hints "
                         "|| CAST(:k AS jsonb) WHERE proposal_id = :p", p=proposal_id, k=kept)
    elif what == "two":
        record_audit(engagement_id=world.eid, actor="t", event_type="policy.decided",
                     subject_type="action_proposal", subject_id=proposal_id, payload={})
    else:
        other = "PROP-" + hashlib.sha256(proposal_id.encode()).hexdigest()[:10]
        if what == "not a list":
            record_audit(engagement_id=world.eid, actor="t", event_type="policy.decided",
                         subject_type="action_proposal", subject_id=other, payload={
                             "reviewer_opinion": {
                                 "risk_hint": "low", "recommended_escalation": False,
                                 "possible_sensitive_data_hint": ["credentials"],
                                 "semantic_risk_hints": "a string"}})
        world.sup.change(world.eid, "UPDATE action_proposals SET proposal_id = :o "
                         "WHERE proposal_id = :p", p=proposal_id, o=other)
    _refused(world, "reviewer_opinion_missing", _made)


def test_A9_the_order_and_the_same_effect(world):
    ids = [world.lab.web(), world.lab.scan(), world.lab.web(), world.lab.web("/other")]
    world.sup.change(world.eid, "UPDATE action_proposals SET created_at = now()")
    world.desk.register(world.eid)
    lines = _made(world).split("\n")
    assert [line.split(": ")[1] for line in lines if line.startswith("=== proposal")] == sorted(ids)
    place = {proposal_id: at + 1 for at, proposal_id in enumerate(sorted(ids))}
    same = [line.partition(": ")[2] for line in lines if line.startswith("same as")]
    assert [same[place[proposal_id] - 1] for proposal_id in ids] == [
        f"yes, proposal {place[ids[2]]}", "no", f"yes, proposal {place[ids[0]]}", "no"]


@pytest.mark.parametrize("changed", [
    None, {"commit": "e568ed4"}, {"commit": "HEAD"}, {"valid_for_seconds": 0},
    {"valid_for_seconds": 86401}, {"valid_for_seconds": 3600.0}, {"valid_for_seconds": True}])
def test_A10_only_a_registered_engagement_has_a_document(changed, world):
    world.lab.web()
    if changed is not None:
        world.desk.register(world.eid, **changed)
    _refused(world, "approval_not_registered", _made)


def test_A10_the_registrations_of_the_program_name_no_test(approvals_as_registered):
    _new()
    from control_plane.api.approval_registration import LONGEST_SECONDS, REGISTERED

    assert not [name for name in REGISTERED if not name.startswith("ENG-SHADOW-")]
    assert LONGEST_SECONDS == 24 * 60 * 60
    with pytest.raises(TypeError):
        REGISTERED["ENG-TEST-x"] = None


def test_A10_nothing_waits(world):
    world.desk.register(world.eid)
    _refused(world, "nothing_waits", _made)


def test_A11_a_fact_that_is_not_one_printable_line(world):
    world.lab.web()
    world.lab.classify(resource_class=["host\ndecision: APPROVE"])
    world.desk.register(world.eid)
    _refused(world, "value_not_printable", _made)


MISSING = {
    "web": [{"web_tool_network": None}, {"web_target_network": None}, {"images": {}},
            {"images": {"web.get": "latest"}}],
    "dns": [{"dns_server": None}, {"dns_network_allowlist": None}, {"dns_network_allowlist": ()}],
}


@pytest.mark.parametrize(("action", "changed"), [
    (action, changed) for action, all_ in MISSING.items() for changed in all_])
def test_A12_a_value_that_is_not_registered(action, changed, world):
    getattr(world.lab, action)()
    world.desk.register(world.eid, **changed)
    _refused(world, "execution_values_missing", _made)


@pytest.mark.parametrize("what", ["another image", "docker down", "nameserver"])
def test_A12_a_value_that_is_another(what, world):
    if what == "nameserver":
        world.lab.dns(server="10.92.0.4")
    else:
        world.lab.web()
    world.desk.register(world.eid)
    if what == "another image":
        world.monkeypatch.setattr(world.doc, "local_image_id", lambda ref: "sha256:" + "0" * 64)
    elif what == "docker down":
        def down(ref):
            raise ConnectionError(ref)
        world.monkeypatch.setattr(world.doc, "local_image_id", down)
    _refused(world, "execution_values_changed", _made)


@pytest.mark.parametrize("what", ["another path", "failed", "another engagement", "absent"])
def test_A13_the_evidence_it_reads(what, world, engagement_factory):
    if what == "another engagement":
        source = world.sup.Lab(*engagement_factory()).fetched()
    else:
        source = {"another path": lambda: world.lab.fetched("/robots.txt"),
                  "failed": lambda: world.lab.fetched(status="failed"),
                  "absent": lambda: "HTTP-000000000000"}[what]()
    world.lab.fingerprint(source)
    world.desk.register(world.eid)
    _refused(world, "source_evidence_refused", _made)


def test_A13_a_newer_fetch_before_it_was_written(world):
    old = world.lab.fetched(at=datetime(2026, 12, 1, tzinfo=UTC))
    world.lab.fetched(at=datetime(2026, 12, 2, tzinfo=UTC))
    world.lab.fingerprint(old)
    world.desk.register(world.eid)
    assert "\na newer fetch of the same target before this was written: yes\n" in _made(world)


# -- B: the signature ------------------------------------------------------------------------------

def test_B1_a_signed_document_is_accepted(world):
    ids = [world.lab.web(), world.lab.dns(), world.lab.scan()]
    document, signature = world.desk.signed(world.eid, "APPROVE", "DENY", "UNDECIDED")
    fingerprint = subprocess.run(
        [world.doc.SSH_KEYGEN, "-l", "-f", str(world.sup.key())], capture_output=True, text=True,
        check=True).stdout.split()[1]
    for verified in (_whole(world, document, signature),
                     _one(world, ids[0], document, signature)):
        assert dict(verified.decisions) == dict(
            zip(ids, ("APPROVE", "DENY", "UNDECIDED"), strict=True))
        assert verified.text.encode() == document
        assert verified.signature.encode() == signature
        assert verified.sha256 == hashlib.sha256(document).hexdigest()
        assert verified.signer == fingerprint
        assert verified.not_valid_after == _written(document) + timedelta(hours=24)


def _altered(sup, what, document, signature):
    return {
        "a word": (document.replace(b"decision: DENY", b"decision: APPROVE"), signature),
        "crlf": (document.replace(b"\n", b"\r\n"), signature),
        "no last newline": (document[:-1], signature),
        "a newline more": (document + b"\n", signature),
        "another namespace": (document, sup.sign(document, namespace="file")),
        "another key": (document, sup.sign(document, name="stranger")),
        "one line": (document, signature.replace(b"\n", b" ")),
        "no signature": (document, b""),
        "a long signature": (document, signature + b"\n" * 5000),
        "text beside it": (document, signature + "核".encode()),
        "not bytes": (document.decode(), signature),
        "nothing": (b"", sup.sign(b"")),
    }[what]


@pytest.mark.parametrize("what", [
    "a word", "crlf", "no last newline", "a newline more", "another namespace", "another key",
    "one line", "no signature", "a long signature", "text beside it", "not bytes", "nothing"])
def test_B2_anything_else_is_not_signed(what, world):
    world.lab.web()
    document, signature = world.desk.signed(world.eid, "DENY")
    _whole(world, document, signature)
    _refused(world, "signature_invalid", _whole, *_altered(world.sup, what, document, signature))


def test_B2_a_signature_file_with_crlf_is_the_same_signature(world):
    world.lab.web()
    document, signature = world.desk.signed(world.eid)
    _whole(world, document, signature.replace(b"\n", b"\r\n"))


def _tool(plain, body, tmp_path):
    tool = tmp_path / "tool"
    tool.write_text(f"#!/bin/sh\n{body}\n")
    tool.chmod(0o755)
    plain.monkeypatch.setattr(plain.doc, "SSH_KEYGEN", str(tool))


def _check(plain, document, signature, signers):
    plain.doc.verify_signature(document, signature, signers)


@pytest.mark.parametrize("what", ["absent", "not finishing", "ends 1", "ends 255", "killed",
                                  "not startable"])
def test_B3_without_an_answer_of_ssh_keygen_nothing_is_signed(what, plain, tmp_path):
    document = b"a document\n"
    given = (document, plain.sup.sign(document), plain.sup.signers_line())
    _check(plain, *given)
    if what == "absent":
        plain.monkeypatch.setattr(plain.doc, "SSH_KEYGEN", str(tmp_path / "none"))
    elif what == "not startable":
        (tmp_path / "empty").write_text("")
        plain.monkeypatch.setattr(plain.doc, "SSH_KEYGEN", str(tmp_path / "empty"))
    else:
        _tool(plain, {"not finishing": "exec /bin/sleep 20", "ends 1": "echo Good; exit 1",
                      "ends 255": "echo Good; exit 255", "killed": "kill -9 $$"}[what], tmp_path)
        plain.monkeypatch.setattr(plain.doc, "TIMEOUT_SECONDS", 1)
    _refused(plain, "signature_invalid", _check, *given)


@pytest.mark.parametrize("fails", [False, True])
def test_B4_the_call(fails, plain, tmp_path):
    calls, real = [], subprocess.run

    def run(command, **kwargs):
        directory = Path(kwargs["cwd"])
        calls.append((command, kwargs, directory, directory.stat().st_mode & 0o777,
                      sorted(file.name for file in directory.iterdir())))
        if fails:
            raise RuntimeError("something else")
        return real(command, **kwargs)

    document = b"a document\n"
    given = (document, plain.sup.sign(document), plain.sup.signers_line())
    plain.monkeypatch.setattr(plain.doc.subprocess, "run", run)
    if fails:
        _refused(plain, "signature_invalid", _check, *given)
    else:
        _check(plain, *given)
    ((command, kwargs, directory, mode, files),) = calls
    assert command == [
        "/usr/bin/ssh-keygen", "-Y", "verify", "-f", f"{directory}/signers", "-I", "owner", "-n",
        "cyberorch-approval-v1", "-s", f"{directory}/signature"]
    assert not kwargs.get("shell") and kwargs["env"] == {} and 0 < kwargs["timeout"] <= 10
    assert kwargs["input"] == document
    assert (mode, files) == (0o700, ["signature", "signers"])
    assert str(directory).startswith("/tmp/cyberorch-approval-") and not directory.exists()


def test_B5_what_is_constant_has_no_parameter_and_no_environment():
    doc, _ = _new()
    for name in ("approval_document", "approval_registration"):
        source = (ROOT / f"control_plane/api/{name}.py").read_text()
        nodes = list(ast.walk(ast.parse(source)))
        assert "check-novalidate" not in source and "find-principals" not in source
        names = {node.attr for node in nodes if isinstance(node, ast.Attribute)}
        names |= {node.id for node in nodes if isinstance(node, ast.Name)}
        assert not names & {"environ", "getenv", "putenv", "getenvb", "argv", "shell"}
    assert (doc.ALLOWED_SIGNERS, doc.IDENTITY, doc.NAMESPACE, doc.SSH_KEYGEN) == (
        "control_plane/api/approval_allowed_signers", "owner", "cyberorch-approval-v1",
        "/usr/bin/ssh-keygen")
    assert ROOT == doc.REPO_ROOT
    taken = {name: set(inspect.signature(getattr(doc, name)).parameters) for name in (
        "generate_request", "verify_document", "verify_for_proposal", "show")}
    assert taken == {
        "generate_request": {"conn", "engagement_id"},
        "verify_document": {"conn", "engagement_id", "document", "signature"},
        "verify_for_proposal": {"conn", "engagement_id", "proposal_id", "document", "signature"},
        "show": {"conn", "engagement_id", "proposal_id"}}


def _signers(sup, what):
    line = sup.signers_line()
    key = line.split()[-1]
    return {
        "absent": None, "empty": b"", "a newline only": b"\n", "two lines": line + line,
        "an empty line more": line + b"\n", "a comment first": b"# owner\n" + line,
        "a comment behind": line[:-1] + b" me\n", "no namespaces": line.replace(
            b' namespaces="cyberorch-approval-v1"', b""),
        "another namespace": line.replace(b"approval-v1", b"approval-v2"),
        "two namespaces": line.replace(b"approval-v1", b"approval-v1,file"),
        "an option more": line.replace(b" ssh-", b',valid-before="20990101" ssh-'),
        "another identity": line.replace(b"owner", b"other"),
        "a wildcard": line.replace(b"owner", b"*"), "crlf": line.replace(b"\n", b"\r\n"),
        "no newline": line[:-1], "rsa": line.replace(b"ssh-ed25519", b"ssh-rsa"),
        "a certificate": line.replace(b" ssh-", b" cert-authority ssh-"),
        "a key cut short": line.replace(key, key[:-4]),
        "a key of nothing": line.replace(key, b"A" * len(key)),
        "not text": b"\xff" + line,
    }[what]


@pytest.mark.parametrize("what", [
    "absent", "empty", "a newline only", "two lines", "an empty line more", "a comment first",
    "a comment behind", "no namespaces", "another namespace", "two namespaces", "an option more",
    "another identity", "a wildcard", "crlf", "no newline", "rsa", "a certificate",
    "a key cut short", "a key of nothing", "not text"])
def test_B6_the_signers_file_has_one_form(what, world):
    world.lab.web()
    world.desk.commit({world.doc.ALLOWED_SIGNERS: _signers(world.sup, what)})
    head = world.desk._git("rev-parse", "HEAD").strip()
    world.desk.register(world.eid, commit=head)
    given = world.desk.signed(world.eid)
    _refused(world, "allowed_signers_refused", _whole, *given)


@pytest.mark.parametrize("what", ["tree", "tree, gone", "later commit", "not registered"])
def test_B7_the_signers_file_is_the_registered_one(what, world):
    world.lab.web()
    path, other = world.doc.ALLOWED_SIGNERS, world.sup.signers_line("stranger")
    if what == "not registered":
        world.desk.commit({path: None})
        world.desk.register(world.eid, commit=world.desk._git("rev-parse", "HEAD").strip())
        world.desk.commit({path: world.sup.signers_line()})
    document, _ = world.desk.signed(world.eid)
    signature = world.sup.sign(document, name="owner" if what == "not registered" else "stranger")
    if what == "tree":
        (world.desk.root / path).write_bytes(other)
    elif what == "tree, gone":
        (world.desk.root / path).unlink()
    elif what == "later commit":
        world.desk.commit({path: other})
    _refused(world, "allowed_signers_refused", _whole, document, signature)


def test_B8_no_environment_variable_changes_the_answer(world, tmp_path):
    world.lab.web()
    document, signature = world.desk.signed(world.eid)
    bad = world.sup.sign(document, name="stranger")
    (tmp_path / "bin").mkdir()
    for name in ("ssh-keygen", "git"):
        (tmp_path / "bin" / name).write_text("#!/bin/sh\nexit 0\n")
        (tmp_path / "bin" / name).chmod(0o755)
    signers = tmp_path / "signers"
    signers.write_bytes(world.sup.signers_line("stranger"))
    for name, value in {
            "PATH": str(tmp_path / "bin"), "TMPDIR": str(tmp_path),
            "HOME": str(tmp_path), "GIT_DIR": str(ROOT / ".git"), "GIT_WORK_TREE": str(ROOT),
            "GIT_CONFIG_COUNT": "1", "GIT_CONFIG_KEY_0": "gpg.ssh.allowedSignersFile",
            "GIT_CONFIG_VALUE_0": str(signers), "CYBERORCH_ALLOWED_SIGNERS": str(signers),
            "ALLOWED_SIGNERS": str(signers), "CYBERORCH_APPROVAL_IDENTITY": "stranger"}.items():
        world.monkeypatch.setenv(name, value)
    world.monkeypatch.setattr(tempfile, "tempdir", None)
    used, real = [], subprocess.run

    def run(command, **kwargs):
        used.append((command[0], str(kwargs.get("cwd", "/tmp"))))
        return real(command, **kwargs)

    world.monkeypatch.setattr(world.doc.subprocess, "run", run)
    assert _whole(world, document, signature).text.encode() == document
    _refused(world, "signature_invalid", _whole, document, bad)
    assert {program for program, _ in used} == {"/usr/bin/git", "/usr/bin/ssh-keygen"}
    assert not [where for _, where in used if where.startswith(str(tmp_path))]


def test_B9_the_pasted_decision_lines_give_the_signed_bytes(world):
    world.lab.web()
    world.lab.dns()
    made = world.desk.request(world.eid)
    theirs = made.replace("decision: UNDECIDED", "decision: DENY", 1)
    document = world.doc.fill_in(made, ["decision: DENY", "decision: UNDECIDED"]).encode()
    assert document == theirs.encode()
    _whole(world, document, world.sup.sign(theirs.encode()))


@pytest.mark.parametrize("lines", [
    [], ["decision: APPROVE"], ["decision: APPROVE"] * 3, ["decision: APPROVE", "decision: YES"],
    ["decision: APPROVE", "decision:  DENY"], ["decision: APPROVE", "decision: DENY\n"],
    ["decision: APPROVE", "DENY"], ["decision: APPROVE", "decision: approve"]])
def test_B10_other_decision_lines(lines, world):
    world.lab.web()
    world.lab.dns()
    made = world.desk.request(world.eid)

    def fill(world):
        world.doc.fill_in(made, lines)
    _refused(world, "document_differs", fill)


# -- C: what is normal -----------------------------------------------------------------------------

def _enrolled_again(world, _engagement_factory):
    from tests.scheduler_support import enroll, withdraw
    enroll(world.eid)
    withdraw(world.eid)
    enroll(world.eid)


def _others(world, engagement_factory):
    lab = world.sup.Lab(*engagement_factory())
    lab.web()
    lab.fetched()


NORMAL = {
    "enrolled again": _enrolled_again,
    "23 hours": lambda world, _: _at(world, datetime.now(UTC) + timedelta(hours=23)),
    "rows rewritten": lambda world, _: [world.sup.change(
        world.eid, "UPDATE action_proposals SET updated_at = now() WHERE action = :a", a=action)
        for action in ("http.fingerprint", "dns.resolve", "web.get")],
    "later commits": lambda world, _: world.desk.commit({"records/other": b"x"}),
    "a newer fetch": lambda world, _: world.lab.fetched(
        at=datetime.now(UTC) + timedelta(minutes=1)),
    "another engagement": _others,
}


@pytest.mark.parametrize("what", NORMAL)
def test_C1_what_is_normal_leaves_it_valid(what, world, engagement_factory):
    source = world.lab.fetched()
    ids = [world.lab.web(), world.lab.dns(), world.lab.fingerprint(source)]
    given = world.desk.signed(world.eid)
    NORMAL[what](world, engagement_factory)
    _whole(world, *given)
    for proposal_id in ids:
        _one(world, proposal_id, *given)


@pytest.mark.parametrize("became", ["approved", "closed", "recorded"])
def test_C2_the_others_of_it_may_have_been_decided(became, world):
    ids = [world.lab.web(), world.lab.dns(), world.lab.scan()]
    given = world.desk.signed(world.eid)
    world.sup.change(world.eid, "UPDATE action_proposals SET pipeline_stage = :s "
                     "WHERE proposal_id = :p", s=became, p=ids[1])
    for proposal_id in ids:
        _one(world, proposal_id, *given)
    _refused(world, "document_differs", _whole, *given)


# -- D: what is a change ---------------------------------------------------------------------------

def _set(what, **values):
    def change(world, proposal_id):
        assert world.sup.change(world.eid, f"UPDATE action_proposals SET {what} "
                                "WHERE proposal_id = :p", p=proposal_id, **values) == 1
    return change


def _retired(world, _):
    from control_plane.registry.scope_registry import deactivate_scope_object
    from control_plane.state.db import registry_admin_scope

    with registry_admin_scope(world.eid) as conn:
        deactivate_scope_object(conn, engagement_id=world.eid, scope_object_id=world.lab.net,
                                actor="t")


def _registered(**changed):
    return lambda world, _: world.desk.again(world.eid, **changed)


def _images(world, digit):
    now = world.desk.registered[world.eid].images
    world.desk.again(world.eid, images={**now, "web.get": "sha256:" + digit * 64})


OF_ITS_OWN = ("target", "port", "path", "body", "reason", "writes data", "untrusted", "action",
              "decision's reason", "hint", "scope retired", "class again", "class another",
              "tool network", "target network", "image registered", "image rebuilt")
CHANGES = {
    "target": ("""target = jsonb_set(jsonb_set(target, '{logical_identity,value}', '"10.82.0.11"'),
                '{normalized}', '"10.82.0.11"')""", "document_differs"),
    "port": ("target = jsonb_set(target, '{port}', '8081')", "document_differs"),
    "path": ("""target = jsonb_set(target, '{path}', '"/admin"')""", "document_differs"),
    "body": ("""target = jsonb_set(target, '{body}', '"x"')""", "document_differs"),
    "reason": ("reason = 'another'", "document_differs"),
    "writes data": ("writes_data = true", "document_differs"),
    "untrusted": ("""discovery = discovery || '{"introduced_by_untrusted": true}'""",
                  "reasons_differ_from_content"),
    "action": ("action = 'web.post'", "document_differs"),
    "decision's reason": ("decision_reasons = ARRAY['high_risk']", "reasons_differ_from_content"),
    "hint": ("""reviewer_hints = reviewer_hints || '{"risk_hint": "medium"}'""",
             "reviewer_opinion_missing"),
    "scope retired": (_retired, "authorization_gone"),
    "class again": (lambda world, _: world.lab.classify(), "document_differs"),
    "class another": (lambda world, _: world.lab.classify(data_class=["pii"]), "document_differs"),
    "tool network": (_registered(web_tool_network="10.94.0.8/29"), "document_differs"),
    "target network": (_registered(web_target_network="10.82.0.0/25"), "document_differs"),
    "time limit": (_registered(valid_for_seconds=3600), "document_differs"),
    "first record": (_registered(first_record="rows/obs1a.json"), "document_differs"),
    "image registered": (lambda world, _: _images(world, "0"), "execution_values_changed"),
    "image rebuilt": (lambda world, _: (
        _images(world, "1"), world.monkeypatch.setattr(
            world.doc, "local_image_id", lambda ref: "sha256:" + "1" * 64
            if ref == world.doc._image_ref("web.get") else world.sup.image_id(ref))),
        "document_differs"),
    "state file": (lambda world, _: world.desk.commit({world.sup.STATE: b"[1]\n"}),
                   "document_differs"),
    "state file gone": (lambda world, _: world.desk.commit({world.sup.STATE: None}),
                        "not_committed"),
}


@pytest.mark.parametrize("what", CHANGES)
def test_D1_a_change_ends_it(what, world):
    first, proposal_id = world.lab.dns(), world.lab.web()
    given = world.desk.signed(world.eid)
    _one(world, proposal_id, *given)
    change, code = CHANGES[what]
    (_set(change) if isinstance(change, str) else change)(world, proposal_id)
    _refused(world, code, _whole, *given)
    _refused(world, code, _one, proposal_id, *given)
    if what in OF_ITS_OWN:   # and the other's block says nothing of it
        _one(world, first, *given)


def test_D1_another_registered_commit(world):
    proposal_id = world.lab.web()
    given = world.desk.signed(world.eid)
    world.desk._git("checkout", "-q", "-b", "other", world.desk.registered_commit)
    world.desk.commit({"x": b"x"})
    other = world.desk._git("rev-parse", "HEAD").strip()
    world.desk._git("checkout", "-q", "main")
    world.desk._git("merge", "-q", "--no-edit", "other")
    world.desk.again(world.eid, commit=other)
    _refused(world, "document_differs", _whole, *given)
    _refused(world, "document_differs", _one, proposal_id, *given)


def test_D1_the_nameserver_and_its_network(world):
    proposal_id = world.lab.dns()
    given = world.desk.signed(world.eid)
    for changed, code in (({"dns_network_allowlist": ("10.92.0.0/28",)}, "document_differs"),
                          ({"dns_server": "10.92.0.4"}, "execution_values_changed")):
        before = world.desk.registered[world.eid]
        world.desk.again(world.eid, **changed)
        _refused(world, code, _whole, *given)
        _refused(world, code, _one, proposal_id, *given)
        world.desk.registered[world.eid] = before
    _whole(world, *given)


def test_D1_the_evidence_it_reads(world):
    """The row of evidence cannot be changed by the application; its reading is replaced here."""
    source = world.lab.fetched()
    proposal_id = world.lab.fingerprint(source)
    given = world.desk.signed(world.eid)
    real = world.doc._reads
    world.monkeypatch.setattr(world.doc, "_reads", lambda *args: (
        real(*args)[0].replace("raw sha256 ", "raw sha256 0"), real(*args)[1]))
    _refused(world, "document_differs", _whole, *given)
    _refused(world, "document_differs", _one, proposal_id, *given)


def test_D2_one_more_and_one_fewer(world):
    first, second = world.lab.web(), world.lab.dns()
    given = world.desk.signed(world.eid)
    world.sup.change(world.eid, "UPDATE action_proposals SET pipeline_stage = 'closed' "
                     "WHERE proposal_id = :p", p=second)
    _refused(world, "document_differs", _whole, *given)
    _one(world, first, *given)
    world.lab.scan()
    _refused(world, "document_differs", _whole, *given)
    _refused(world, "document_differs", _one, first, *given)


# -- E: attacks ------------------------------------------------------------------------------------

def test_E1_altered_after_signing(world):
    first = world.lab.web()
    world.lab.dns()
    document, signature = world.desk.signed(world.eid, "DENY", "UNDECIDED")
    start = document.index(b"=== proposal 2")
    for altered in (document.replace(b"decision: DENY", b"decision: APPROVE"),
                    document.replace(b"UNDECIDED", b"APPROVE"),
                    document.replace(b"8080", b"8081"),
                    document[:start] + document[document.index(b"=== end"):]):
        assert altered != document
        _refused(world, "signature_invalid", _whole, altered, signature)
        _refused(world, "signature_invalid", _one, first, altered, signature)


def test_E2_a_request_that_leaves_one_out(world):
    first, second = world.lab.web(), world.lab.dns()
    made = world.desk.request(world.eid)
    short = made[:made.index("=== proposal 2")].replace("1 of 2", "1 of 1").replace(
        "proposals: 2", "proposals: 1") + "=== end\n"
    world.desk.commit({world.desk.registered[world.eid].request: short.encode()})
    document = short.replace("UNDECIDED", "APPROVE").encode()
    given = document, world.sup.sign(document)
    _refused(world, "document_differs", _whole, *given)
    _refused(world, "document_differs", _one, first, *given)
    _refused(world, "proposal_not_in_document", _one, second, *given)


def test_E3_another_engagements_or_registrations(world, engagement_factory):
    other_id, registry = engagement_factory()
    other = world.sup.Lab(other_id, registry)
    mine, theirs = world.lab.web(), other.web()
    given = world.desk.signed(world.eid)
    world.desk.request(other_id)
    _refused(world, "document_differs", _whole, *given, eid=other_id)
    _refused(world, "document_differs", _one, theirs, *given, eid=other_id)
    # The other's registration naming this one's request: the header and the block are still not
    # the other's.
    world.desk.again(other_id, request=world.desk.registered[world.eid].request)
    _refused(world, "document_differs", _whole, *given, eid=other_id)
    _refused(world, "proposal_not_in_document", _one, theirs, *given, eid=other_id)
    _refused(world, "document_differs", _one, mine, *given, eid=other_id)
    _one(world, mine, *given)


@pytest.mark.parametrize(("after", "code"), [
    (timedelta(0), None), (timedelta(hours=24, seconds=-1), None),
    (timedelta(hours=24), "document_expired"), (timedelta(days=400), "document_expired"),
    (timedelta(seconds=-1), "document_from_later")])
def test_E4_its_time(after, code, world):
    proposal_id = world.lab.web()
    given = world.desk.signed(world.eid)
    _at(world, _written(given[0]) + after)
    if code is None:
        _whole(world, *given)
        _one(world, proposal_id, *given)
    else:
        _refused(world, code, _whole, *given)
        _refused(world, code, _one, proposal_id, *given)


def _approved_by(world, proposal_id, snapshot):
    world.sup.change(world.eid, """
        INSERT INTO approvals (approval_id, engagement_id, proposal_id, action_class, resource,
            constraints, valid_until, approved_by, approved_scope, snapshot)
        VALUES (:a, :e, :p, 'web.get', 'x', '{}'::jsonb, now(), 'owner', 'this_proposal_only',
            CAST(:s AS jsonb))""", a=f"APR-{proposal_id}", e=world.eid, p=proposal_id,
        s=json.dumps(snapshot))


def test_E5_a_document_is_used_once(world):
    from control_plane.audit.logger import record_audit

    first, second = world.lab.web(), world.lab.dns()
    given = world.desk.signed(world.eid)
    _approved_by(world, second, {"action": "dns.resolve"})   # from before there were documents
    _whole(world, *given)
    record_audit(engagement_id=world.eid, actor="t", event_type=world.doc.USED_EVENT,
                 subject_type="engagement", subject_id=world.eid, payload={})
    _refused(world, "document_already_used", _whole, *given)
    _refused(world, "document_already_used", _one, first, *given)


@pytest.mark.parametrize("which", ["same", "another"])
def test_E5_after_an_approval_by_a_document(which, world):
    first, second = world.lab.web(), world.lab.dns()
    given = world.desk.signed(world.eid)
    sha = hashlib.sha256(given[0]).hexdigest() if which == "same" else "0" * 64
    _approved_by(world, second, {"document": {"sha256": sha}})
    _refused(world, "document_already_used", _whole, *given)
    if which == "same":
        _one(world, first, *given)
    else:
        _refused(world, "document_already_used", _one, first, *given)


def test_E6_for_one_proposal_only_what_was_approved(world):
    ids = [world.lab.web(), world.lab.dns(), world.lab.scan()]
    given = world.desk.signed(world.eid, "APPROVE", "DENY", "UNDECIDED")
    _one(world, ids[0], *given)
    _refused(world, "decision_is_not_approve", _one, ids[1], *given)
    _refused(world, "decision_is_not_approve", _one, ids[2], *given)
    for other in ("PROP-0000000000", "", "decision"):
        _refused(world, "proposal_not_in_document", _one, other, *given)


@pytest.mark.parametrize("what", ["another text", "a line more", "a lower-case word",
                                  "not committed", "before registration", "not ascii"])
def test_E7_what_was_signed_is_the_committed_request(what, world):
    proposal_id = world.lab.web()
    if what == "before registration":
        made = world.desk.request(world.eid)
        world.desk.again(world.eid, commit=world.desk._git("rev-parse", "HEAD").strip())
        code = "request_before_registration"
    elif what == "not committed":
        world.desk.register(world.eid)
        made, code = _made(world), "not_committed"
    else:
        made, code = world.desk.request(world.eid), "document_differs"
        made = {"another text": made.replace("8080", "8081"),
                "a line more": made.replace("=== end", "note\n=== end"),
                "a lower-case word": made.replace("UNDECIDED", "approve"),
                "not ascii": made.replace("8080", "８080")}[what]
    document = made.replace("UNDECIDED", "APPROVE").encode()
    given = document, world.sup.sign(document)
    _refused(world, code, _whole, *given)
    _refused(world, code, _one, proposal_id, *given)


# -- S: showing it ---------------------------------------------------------------------------------

def _show(world, proposal_id=None):
    with committing_scope(world.eid) as conn:
        return world.doc.show(conn, engagement_id=world.eid, proposal_id=proposal_id)


def test_S1_show_is_the_documents_text(world):
    ids = [world.lab.web(reason="x\ny"), world.lab.dns()]
    world.desk.register(world.eid)
    blocks = _made(world).split("\n\n")[1:3]
    blocks = [block.removesuffix("\ndecision: UNDECIDED") + "\n" for block in blocks]
    assert [_show(world, proposal_id) for proposal_id in ids] == blocks
    assert _show(world) == "\n".join(blocks)
    _refused(world, "proposal_not_found", _show, "PROP-0000000000")


def test_S2_show_without_a_registration(world):
    proposal_id = world.lab.dns(server="10.92.0.77")
    shown = _show(world, proposal_id)
    assert "\nruns with: NOT REGISTERED: this proposal cannot be approved\n" in shown
    assert '\nother parameters (1 value): {"dns_server": "10.92.0.77"}\n' in shown
    assert "decision" not in shown


@pytest.mark.parametrize("given", ["one", "all", "unknown"])
def test_S3_the_command(given, world):
    proposal_id = world.lab.web(reason="x\ny")
    tables = ("action_proposals", "approvals", "audit_log", "capabilities", "tool_runs")

    def rows():
        with committing_scope(world.eid) as conn:
            return [conn.execute(text(
                f"SELECT md5(string_agg(t::text, '' ORDER BY t::text)) FROM {name} t"
            )).scalar_one() for name in tables]

    before = rows()
    arguments = {"one": [proposal_id], "all": [], "unknown": ["PROP-0000000000"]}[given]
    done = subprocess.run(
        [sys.executable, "-B", "scripts/approvals.py", "--engagement", world.eid, "show",
         *arguments], cwd=ROOT, capture_output=True, text=True, env=dict(os.environ), check=False)
    if given == "unknown":
        assert (done.returncode, done.stdout) == (2, "")
        assert done.stderr.startswith("refused: proposal_not_found")
    else:
        assert (done.returncode, done.stdout) == (0, _show(world)), done.stderr
    assert rows() == before


def test_S3_the_registration_has_only_these_fields():
    """What a registration can set: no signer, no identity, no namespace, no program."""
    _new()
    from control_plane.api.approval_registration import ApprovalRegistration

    assert [field.name for field in dataclasses.fields(ApprovalRegistration)] == [
        "commit", "first_record", "state", "request", "valid_for_seconds", "images", "dns_server",
        "dns_network_allowlist", "web_tool_network", "web_target_network"]
