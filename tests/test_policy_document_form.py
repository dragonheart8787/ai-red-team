"""The one form of a policy document (plan items 325 and 327): what ``tests/test_guard_policy.py``
does not ask by running a proposal through the whole pipeline.

Here: every fault of a document is named at once; what is compared in one spelling and what as it
was written; the engine's own DENY of an answer that is missing; a baseline that is no document, for
an engagement that froze with it; what the audit and the two scripts say. No model, no host.
"""

from __future__ import annotations

import copy
import json
import subprocess
import sys
import uuid
from pathlib import Path

import pytest
from sqlalchemy import text

from control_plane.api import function_api
from control_plane.canonicalizer.authorization import AuthorizationResolution
from control_plane.canonicalizer.metadata import MetadataResolution, Observation
from control_plane.canonicalizer.target import normalize_target
from control_plane.policy import document as form
from control_plane.policy.engine import build_policy_input, evaluate
from control_plane.policy.layers import (
    PolicyLayerError,
    _merge_documents,
    list_effective_policy_layers,
    load_effective_policy,
    publish_policy_layer,
)
from control_plane.policy.merge import ENFORCE_SWITCHES
from control_plane.registry.scope_registry import ScopeObject
from control_plane.state.db import engagement_scope, global_policy_admin_scope
from tests import guard_stub as g
from tests.helpers import EngagementManager, deactivate_global_layer, make_engagement

ROOT = Path(__file__).resolve().parents[1]
SCAN, HOST = "network.scan", "10.83.0.5"
INVALID = "policy_document_invalid"


# -- the form --------------------------------------------------------------------------------------

GOOD = (
    {}, {"scope_allow": []}, {"scope_deny": ["*"]}, {"rate_limit": 0}, {"rate_limit": 2.5},
    {"scope_allow": None, "scope_deny": None, "data_deny": None, "rate_limit": None,
     "actions": None, "goal_fit_actions": None},
    {"scope_deny": [HOST, "10.83.0.0/24", "db.lab.example", "*.lab.example", "DB.lab.example",
                    "http://db.lab.example/a", "2001:db8::1", "2001:db8::/32"]},
    {"data_deny": ["PII", "trade_secret", "class2"]}, {"goal_fit_actions": [SCAN]},
    {"actions": {SCAN: "ALLOW", "web.get": "DENY", "code.scan": "INHERIT"}},
    {"task_relation_enforce": True, "goal_fit_enforce": False},
)
#: (the document, what its one sentence has to contain).
BAD = (
    ([], "must be an object"), (None, "must be an object"), ("text", "must be an object"),
    ({"action": {}}, "action is no key"), ({"scope_deny": HOST}, "scope_deny must be a list"),
    ({"scope_deny": False}, "scope_deny must be a list"),
    ({"scope_deny": ["10.83.0.*"]}, "write a network, such as 10.83.0.0/24"),
    ({"scope_deny": [None]}, "is no text"), ({"scope_deny": [" " + HOST]}, "a space at an end"),
    ({"scope_deny": ["10.83.0.5-9"]}, "neither an address nor a name"),
    ({"scope_deny": ["10.83.0.5/24"]}, "no address, network, name or URL"),
    ({"scope_deny": [f"::ffff:{HOST}"]}, "IPv4 address written as IPv6"),
    ({"scope_deny": [f"::ffff:{HOST}/120"]}, "scope_deny"),
    ({"scope_deny": ["fe80::1%eth0"]}, "has a zone"), ({"scope_deny": ["team/x"]}, "no address"),
    ({"scope_deny": ["http://[10.83.0.5/"]}, "no address"), ({"scope_deny": [""]}, "no address"),
    ({"scope_allow": ["*"]}, "scope_allow"), ({"scope_allow": ["10.83.0.*"]}, "scope_allow"),
    ({"data_deny": ["trade-secret"]}, "no data class"), ({"data_deny": ["pii\n"]}, "no data class"),
    ({"data_deny": [1]}, "no data class"), ({"rate_limit": True}, "rate_limit must be"),
    ({"rate_limit": -1}, "rate_limit must be"), ({"rate_limit": float("inf")}, "rate_limit must"),
    ({"rate_limit": 10 ** 400}, "rate_limit must be"), ({"rate_limit": "5"}, "rate_limit must be"),
    ({"actions": [SCAN]}, "actions must be an object"),
    ({"actions": {"network.*": "DENY"}}, "write the names: network.recon, network.scan"),
    ({"actions": {"data.read": "DENY"}}, "no registered action"),
    ({"actions": {SCAN: "deny"}}, "must be one of ALLOW, DENY, INHERIT"),
    ({"actions": {SCAN: None}}, "must be one of"), ({"actions": {SCAN: ["DENY"]}}, "must be one"),
    ({"goal_fit_actions": ["web.scan"]}, "no registered action"),
    ({"goal_fit_enforce": None}, "must be a boolean"),
    ({"task_relation_enforce": 1}, "must be a boolean"),
)


@pytest.mark.parametrize("document", GOOD, ids=json.dumps)
def test_a_document_of_the_form_has_nothing_against_it(document):
    assert form.problems(document) == ()
    assert not _merge_documents([("engagement", document)]).invalid


@pytest.mark.parametrize("document,said", BAD, ids=range(len(BAD)))
def test_a_document_that_is_not_has_one_sentence_against_it(document, said):
    (found,) = form.problems(document)
    assert said in found
    policy = _merge_documents([("baseline_global", {"actions": {SCAN: "ALLOW"}}),
                               ("engagement", document)])
    assert [one.problems for one in policy.invalid] == [(found,)] or document is None
    assert policy.invalid and policy.action_decision(SCAN) == "DENY"


def test_every_switch_of_the_merge_is_a_key_of_the_form():
    assert form.SWITCHES == ENFORCE_SWITCHES


def test_all_the_faults_are_told_at_once_and_a_dry_run_tells_the_same(engagement_id):
    document = {"action": {}, "scope_deny": ["10.83.0.*", HOST], "rate_limit": "nan",
                "actions": {SCAN: "Deny"}}
    said = []
    for dry_run in (False, True):
        with engagement_scope(engagement_id) as conn, pytest.raises(PolicyLayerError) as refused:
            publish_policy_layer(conn, engagement_id=engagement_id, layer="engagement", version=1,
                                 document=document, actor="test", scoped_to_engagement=True,
                                 dry_run=dry_run)
        said.append(str(refused.value))
    assert said[0] == said[1]
    for one in ("action is no key", "'10.83.0.*'", "rate_limit must be", f"actions.{SCAN} must be"):
        assert one in said[0]


def test_an_action_taken_out_of_the_registry_takes_the_documents_that_name_it_with_it(monkeypatch):
    """So the documents are dealt with first: docs/NEW_TOOL_ONBOARDING.md."""
    document = {"actions": {SCAN: "ALLOW", "web.post": "DENY"}}
    assert form.problems(document) == ()
    monkeypatch.setattr(form, "registered_actions", lambda: frozenset({SCAN}))
    assert form.problems(document) == ("actions: 'web.post' is no registered action",)
    assert _merge_documents([("engagement", document)]).invalid


# -- one spelling, and the text as it was written --------------------------------------------------


def asked(*documents, target=("ip", HOST), scope=("cidr", "10.83.0.0/24"), classes=("network",),
          seen=(), authorized=True, source="engagement_scope", action=SCAN):
    """The engine's input for a proposal that is in order, but for what the caller says."""
    target = normalize_target({"logical_identity": dict(zip(("type", "value"), target,
                                                             strict=True))})
    scope_object = ScopeObject("S1", "E", *scope, (action,), 1, True)
    return build_policy_input(
        target=target, action=action, scope_objects=[scope_object], risk_hint="low",
        authorization=AuthorizationResolution(authorized, "S1", scope_object),
        metadata=MetadataResolution(
            "AUTHORITATIVE", True, data_class=tuple(classes),
            observations=tuple(Observation("OBSERVED", "test", (), (one,)) for one in seen)),
        policy=_merge_documents([("baseline_global", {"actions": {action: "ALLOW"}}),
                                 *(("customer", one) for one in documents)]),
        capability_request={"max_duration_seconds": 60, "max_targets": 1},
        authorization_source=source)


def answered(*args, **kwargs):
    decision = evaluate(asked(*args, **kwargs))
    return decision.decision, set(decision.deny_reasons) | set(decision.approval_reasons)


def test_a_class_seen_in_another_spelling_than_the_customers_still_goes_to_a_person():
    """``non_authoritative_sensitivity`` compares the texts as they were written. One spelling for
    both is for ``data_deny``; here it would turn HUMAN_APPROVAL into ALLOW."""
    asks = ("HUMAN_APPROVAL", {"non_authoritative_sensitivity"})
    assert answered(classes=["pii"], seen=["PII"]) == asks
    assert answered(classes=["pii"], seen=["PII"])[0] != answered(classes=["pii"], seen=["pii"])[0]
    assert answered(classes=["pii"], seen=["pii"]) == ("ALLOW", set())
    assert answered({"data_deny": ["secret"]}, classes=["pii"], seen=["PII"]) == asks
    given = asked(classes=["pii"], seen=["PII"])["resource_metadata"]
    assert (given["data_class"], given["observations"][0]["data_class"]) == (["pii"], ["PII"])


@pytest.mark.parametrize("kind", ["classes", "seen"])
@pytest.mark.parametrize("denied,registered", [("PII", "pii"), ("pii", "PII"), ("pii", "???"),
                                               ("trade_secret", " Trade Secret ")])
def test_a_denied_class_is_denied_in_every_spelling_of_either_side(kind, denied, registered):
    classes = {"classes": ["network"], "seen": [], kind: [registered]}
    decision, reasons = answered({"data_deny": [denied]}, **classes)
    assert decision == "DENY" and "forbidden_data" in reasons
    assert answered({"data_deny": ["other"]}, classes=["network"])[0] == "ALLOW"


AD, REPO, SSH = (("ad_domain", "corp.lab.example"), ("repo", "https://git.example/team/x"),
                 ("repo", "team/x"))
#: target, denied, whether it is denied now, whether the text comparison denied it before.
KINDS = (
    (AD, "corp.lab.example", True, True), (AD, "CORP.lab.example", True, False),
    (("ad_domain", "CORP.lab.example"), "CORP.lab.example", True, True),
    (("ad_domain", "CORP.lab.example"), "corp.lab.example", True, False),
    (AD, "*.lab.example", True, False), (AD, "*.corp.lab.example", True, False),
    (AD, "dc1.corp.lab.example", True, False), (AD, "ldap://x", None, False),
    (AD, "lab.example", False, False), (AD, "other.example", False, False),
    (REPO, "https://git.example/team/x", True, True), (REPO, "git.example", True, False),
    (REPO, "GIT.example", True, False), (REPO, "*.example", True, False),
    (REPO, "https://git.example/", True, False), (REPO, "other.example", False, False),
    # a repository that is no URL is on no host that can be told: any denied target denies it
    (SSH, "git.example", True, False), (SSH, "team/x", None, True),
    (SSH, None, False, False),
)


@pytest.mark.parametrize("target,denied,now,before", KINDS)
def test_scope_deny_and_the_targets_that_are_no_address(target, denied, now, before):
    """The same text, other capitals, the domain above, the repository's host. ``None``: the entry
    is no target, so the document is refused and, where it is stored, everything is denied. What was
    denied before is denied."""
    documents = [] if denied is None else [{"scope_deny": [denied]}]
    decision, reasons = answered(*documents, target=target, scope=target)
    wanted = {True: ("DENY", "target_in_deny_scope"), None: ("DENY", INVALID)}.get(now)
    assert (decision, reasons) == ("ALLOW", set()) if wanted is None else (
        decision == wanted[0] and wanted[1] in reasons)
    assert (denied == target[1]) == before and not (before and decision != "DENY")


def test_an_address_written_as_IPv6_or_with_a_zone_is_the_address():
    for target, denied in ((("ip", f"::ffff:{HOST}"), HOST), (("ip", "fe80::1%eth0"), "fe80::/10"),
                           (("ip", "fe80::1%eth0"), "fe80::1"),
                           (("url", f"http://[::ffff:{HOST}]/"), "10.83.0.0/24")):
        decision, reasons = answered({"scope_deny": [denied]}, target=target, scope=target)
        assert decision == "DENY" and "target_in_deny_scope" in reasons, target


@pytest.mark.parametrize("target,allow,decision", [
    (AD, "corp.lab.example", "ALLOW"), (AD, "CORP.lab.example", "ALLOW"),
    (AD, "*.lab.example", "ALLOW"), (AD, "dc1.corp.lab.example", "DENY"),
    (REPO, "https://GIT.example/team/x", "ALLOW"), (REPO, "git.example", "ALLOW"),
    (REPO, "https://git.example/", "DENY"), (SSH, "git.example", "DENY"),
    (("fqdn", "db.lab.example"), "http://db.lab.example/", "DENY"),
    (("cidr", "10.83.0.0/24"), HOST, "DENY"),
])
def test_scope_allow_has_to_have_the_whole_target(target, allow, decision):
    said, reasons = answered({"scope_allow": [allow]}, target=target, scope=target)
    assert said == decision and ("target_not_in_allow_scope" in reasons) == (decision == "DENY")


# -- the engine ------------------------------------------------------------------------------------

CHECKS = {"documents_valid": INVALID, "deny_overlap": "target_in_deny_scope",
          "allow_covered": "target_not_in_allow_scope", "data_denied": "forbidden_data"}


@pytest.mark.parametrize("name,code", CHECKS.items())
def test_an_answer_that_is_missing_or_is_not_the_good_one_is_a_DENY(name, code):
    good = asked()
    assert evaluate(good).decision == "ALLOW" and set(good["policy_checks"]) == set(CHECKS)
    for bad in ("missing", None, not good["policy_checks"][name], "true", 1, []):
        given = copy.deepcopy(good)
        if bad == "missing":
            del given["policy_checks"][name]
        else:
            given["policy_checks"][name] = bad
        decision = evaluate(given)
        assert (decision.decision, set(decision.deny_reasons)) == ("DENY", {code}), bad
    without = {key: value for key, value in good.items() if key != "policy_checks"}
    assert set(evaluate(without).deny_reasons) == set(CHECKS.values())


@pytest.mark.parametrize("key,entry,code", [
    ("scope_deny", HOST, "target_in_deny_scope"),
    ("scope_deny", "10.83.0.*", "target_in_deny_scope"),
    ("data_deny", "network", "forbidden_data")])
def test_the_comparison_of_the_texts_goes_on_denying_by_itself(key, entry, code):
    """The older rules stay: the new answers add to them. ``10.83.0.*`` is in no document any more,
    and the rule that read it is as it was."""
    given = asked()
    given["policy"][key] = [entry]
    assert evaluate(given).deny_reasons == (code,)


@pytest.mark.parametrize("target", [AD, REPO, ("fqdn", "a.lab.example"),
                                    ("url", "http://a.lab.example/")])
def test_the_resolvers_refusal_is_a_DENY_for_every_type_of_target(target):
    """The scope object covers the target by the Rego's own look at it; the resolver says no."""
    assert answered(target=target, scope=target) == ("ALLOW", set())
    assert answered(target=target, scope=target, authorized=False) == (
        "DENY", {"authorization_not_resolved"})
    assert asked(source="discovery")["action"]["authorization"]["source"] == "discovery"


def test_a_resolver_that_did_not_answer_is_a_DENY():
    given = asked(target=AD, scope=AD)
    assert evaluate(given).decision == "ALLOW"
    for answer in ({}, {"authorized": None}, {"authorized": "true"}):
        decision = evaluate({**given, "authorization_resolution": answer})
        assert decision.decision == "DENY"
        assert decision.deny_reasons == ("authorization_not_resolved",), answer


def test_the_proposals_own_source_reaches_the_engine(engagement_factory, monkeypatch):
    """The program does not write ``engagement_scope`` in the place of what the proposal said."""
    given, real = [], function_api.evaluate
    monkeypatch.setattr(function_api, "evaluate",
                        lambda one, *a, **k: (given.append(one), real(one, *a, **k))[1])
    world = g.make_world(*engagement_factory())
    for source in ("engagement_scope", "discovery"):
        proposal = world.proposal(world.task(), None, authorization={
            "source": source, "scope_object_id": world.scope_id})
        g.directly(world, proposal)
    assert [one["action"]["authorization"]["source"] for one in given] == [
        "engagement_scope", "discovery"]


# -- a baseline that is no document, and the engagements that froze with it ------------------------


def past_the_form(document, customer):
    """A global baseline of one customer's, stored without the publication."""
    with global_policy_admin_scope() as conn:
        return conn.execute(
            text("INSERT INTO policy_layers (layer, version, customer_id, document, active) "
                 "VALUES ('baseline_global', :v, :c, CAST(:d AS jsonb), TRUE) RETURNING id"),
            {"v": uuid.uuid4().int % 2_000_000_000, "c": customer,
             "d": json.dumps(document)}).scalar_one()


def world_of(engagement_id):
    return g.make_world(engagement_id, EngagementManager(engagement_id))


def scanned(world, n):
    """A proposal that is in order, through the whole pipeline."""
    return g.directly(world, world.proposal(world.task(n), None))


def script(name, *args):
    return subprocess.run([sys.executable, str(ROOT / "scripts" / name), *args], cwd=ROOT,
                          capture_output=True, text=True, timeout=60, stdin=subprocess.DEVNULL)


def test_a_retired_baseline_that_is_no_document_still_denies_the_engagement_that_froze_with_it(
        db_available):
    """Retiring it is for the engagements made afterwards. This one has to be replaced by a new
    engagement: nothing takes the baseline out of it, and no exception is made."""
    customer = f"CUST-FORM-{uuid.uuid4().hex[:10]}"
    frozen, later = (f"ENG-TEST-{uuid.uuid4().hex[:12]}" for _ in range(2))
    layer_id = past_the_form({"scope_denny": [HOST]}, customer)
    try:
        make_engagement(frozen, customer)
        world = world_of(frozen)
        before = scanned(world, 5)
        listed = script("manage_global_policy.py", "list").stdout
        assert deactivate_global_layer(layer_id)
        after = scanned(world, 6)
        make_engagement(later, customer)
        fresh = scanned(world_of(later), 5)
    finally:
        deactivate_global_layer(layer_id)
    for attempt in (before, after):
        assert attempt.decisions == ("DENY",)
        g.assert_refused(attempt, INVALID)
    assert fresh.decisions == ("ALLOW",) and fresh.sandbox_calls == 1

    with engagement_scope(frozen) as conn:
        policy = load_effective_policy(conn, frozen)
        (layer,) = [one for one in list_effective_policy_layers(conn, frozen) if one.problems]
    sentence = form.problems({"scope_denny": [HOST]})[0]
    assert [one.as_dict() for one in policy.invalid] == [
        {"layer": "baseline_global", "id": layer_id, "problems": [sentence]}]
    assert (layer.id, layer.retired, layer.problems) == (layer_id, True, (sentence,))
    # the decision's record names the document
    for row in g.read(frozen, "SELECT payload FROM audit_log WHERE event_type = 'policy.decided'"):
        assert row["payload"].get("invalid_policy_documents") == [policy.invalid[0].as_dict()]
    for row in g.read(later, "SELECT payload FROM audit_log WHERE event_type = 'policy.decided'"):
        assert "invalid_policy_documents" not in row["payload"]
    # the scripts
    part = listed[listed.index(f"id={layer_id} "):].split("\nid=")[0]
    assert "NOT VALID" in part and sentence in part
    shown = script("policy_layers.py", "--engagement", frozen, "--action", SCAN)
    assert shown.returncode == 1 and f"{SCAN}: DENY" in shown.stdout
    for said in ("EVERY ACTION IS DENY", "Create a new engagement", f"id={layer_id} ",
                 "RETIRED since, still in force here", f"NOT VALID: {sentence}"):
        assert said in shown.stdout, said
    as_json = json.loads(script("policy_layers.py", "--engagement", frozen, "--json").stdout)
    (found,) = [one for one in as_json["layers"] if one["id"] == layer_id]
    assert found["retired"] is True and found["problems"] == [sentence]
    clean = script("policy_layers.py", "--engagement", later)
    assert "NOT VALID" not in clean.stdout and "EVERY ACTION" not in clean.stdout


@pytest.mark.parametrize("document", [None, [], "text", 5, {"actions": [SCAN]}])
def test_the_scripts_show_a_stored_row_that_is_no_object(engagement_id, document):
    from tests.test_guard_policy import past_the_form as stored

    stored(engagement_id, document, layer="engagement")
    shown = script("policy_layers.py", "--engagement", engagement_id, "--action", SCAN)
    assert shown.returncode == 1 and "NOT VALID" in shown.stdout, shown.stderr
    assert script("policy_layers.py", "--engagement", engagement_id, "--json").returncode == 0


# -- a class that nobody ever registered ----------------------------------------------------------


def test_a_publication_notes_the_denied_classes_no_record_ever_had(engagement_factory):
    engagement_id, registry = engagement_factory()
    g.World(engagement_id, "", registry).classified("ip", HOST, "Trade Secret")
    g.publish(engagement_id, {"data_deny": ["Trade_Secret", "trade_secrets"]})
    g.publish(engagement_id, {"rate_limit": 5}, version=2)
    rows = g.read(engagement_id, "SELECT payload FROM audit_log WHERE event_type = "
                                 "'policy_layer.published' ORDER BY audit_id")
    assert [row["payload"]["unseen_data_classes"] for row in rows] == [["trade_secrets"], []]


def test_the_global_script_says_that_it_cannot_look():
    done = script("manage_global_policy.py", "publish", "--layer", "emergency_overlay",
                  "--version", "1", "--document", '{"data_deny": ["Trade_Secret"]}', "--actor",
                  "test", "--dry-run")
    assert done.returncode == 0 and "cannot check" in done.stdout and "Trade_Secret" in done.stdout


@pytest.mark.parametrize("text", [
    '{"actions": {"network.scan": "DENY"}, "actions": {}}',
    '{"actions": {"network.scan": "DENY", "network.scan": "INHERIT"}}'], ids=["key", "action"])
@pytest.mark.parametrize("by_file", [False, True], ids=["argument", "file"])
def test_V20h_a_key_written_twice_is_refused_and_not_reduced_to_the_last(text, by_file, tmp_path):
    (tmp_path / "document.json").write_text(text)
    source = (["--document-file", str(tmp_path / "document.json")] if by_file
              else ["--document", text])
    done = script("manage_global_policy.py", "publish", "--layer", "emergency_overlay",
                  "--version", "1", *source, "--actor", "test", "--dry-run")
    assert done.returncode == 1 and "more than once" in done.stderr, done.stdout
