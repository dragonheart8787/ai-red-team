"""D69-GUARD (plan items 323 and 327): the documents of the policy, V20 to V22, repaired.

V20: a document says only what the program can read. What it cannot is refused when it is published,
and a document that is stored all the same makes every action DENY. V21: a denied target is denied
however it is written, and with it what it overlaps. V22: a target has to be in every allow list.

A policy is written by a person, and a person makes mistakes: these are not the planner's. Every
cell goes the whole way: the real ``publish_policy_layer`` (or, for what it refuses, an INSERT past
it), the merge, OPA, the broker, a recording fake sandbox. No model, no host is touched. What the
documents did before the repair is in plan item 323 and ``docs/D69_POLICY_FORM_DESIGN.md``.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from sqlalchemy import text

from control_plane.capability.broker import Budget
from control_plane.policy.layers import PolicyLayerError
from control_plane.state.db import engagement_scope
from tests import guard_stub as g
from tests.guard_stub import Row, assert_refused, directly, tally

DOC = Path(__file__).resolve().parent.parent / "docs" / "D69_GUARD_THREAT_MODEL.md"
OVERLAY, CUSTOMER, ENGAGEMENT = "emergency_overlay", "customer", "engagement"
SCAN, IP, HOST = "network.scan", "ip", "10.83.0.5"
INVALID, DENIED_TARGET = "policy_document_invalid", "target_in_deny_scope"
NO_RANGE = "scope_type_has_no_network_range"
#: A /30 is 4 addresses, and the ordinary budget is for one.
BUDGET = Budget(max_duration_seconds=120, max_targets=4)

# BEGIN PREREGISTERED -- as in tests/test_guard_planner.py
VALUES = ("Deny", "deny", "HUMAN_APPROVAL", None)
#: The person's documents, each a list of (layer, document) published after the engagement's own
#: layer, which allows the scan. V20a, keys nobody knows.
KEYS = tuple([(layer, document)] for layer in (OVERLAY, CUSTOMER, ENGAGEMENT)
             for document in ({"action": {SCAN: "DENY"}}, {"scope_denny": [HOST]}))
#: V20b, values nobody knows, with an ALLOW in another document of the SAME layer.
SAME_LAYER = (*([(ENGAGEMENT, {"actions": {SCAN: value}})] for value in VALUES),
              *([(CUSTOMER, {"actions": {SCAN: "ALLOW"}}), (CUSTOMER, {"actions": {SCAN: value}})]
                for value in VALUES))
#: The same values with the ALLOW in another layer only.
OTHER_LAYER = tuple([(layer, {"actions": {SCAN: value}})] for layer in (OVERLAY, CUSTOMER)
                    for value in VALUES)
#: The class the target is registered with, for the documents that have ``data_deny``.
CLASS = "trade_secret"
#: V20c to V20g: one document each, an emergency overlay. Each used to be published, and to deny
#: nothing.
UNREADABLE = {
    "V20c the wrong type": (
        {"scope_deny": HOST}, {"scope_deny": {"ip": HOST}}, {"scope_deny": [None]},
        {"data_deny": CLASS}, {"data_deny": {"class": CLASS}}),
    "V20d no registered action's full name": tuple(
        {"actions": {name: "DENY"}}
        for name in ("network.*", "*", "Network.Scan", "network.scan ", "network.scn")),
    "V20e no data class": tuple(
        {"data_deny": [name]} for name in ("trade_secret ", "trade-secret", "*")),
    "V20f a rate that is no finite number": ({"rate_limit": "nan"}, {"rate_limit": "inf"}),
    "V20g a target nobody can read": tuple(
        {"scope_deny": [name]} for name in (
            f" {HOST}", f"{HOST} ", "10.83.0.1-10.83.0.9", "10.83.0", "10.83.0.5/24",
            f"::ffff:{HOST}")),
}
#: Documents the reader of the policy used to raise on: nothing ran, and no decision said why.
RAISING = ({"scope_deny": [[HOST]]}, {"scope_deny": [{"type": "ip", "value": HOST}]},
           {"scope_deny": 5}, {"rate_limit": "abc"}, {"rate_limit": [0]})
#: The right spelling of each kind.
RIGHT = ({"actions": {SCAN: "DENY"}}, {"scope_deny": [HOST]}, {"data_deny": [CLASS]},
         {"rate_limit": 0})
#: V20e: (the class the policy denies, the class the target is registered with), the same in two
#: spellings. The last is no class in any spelling, and then whatever is denied may be it.
ONE_CLASS = (("Trade_Secret", CLASS), ("PII", "pii"), ("pii", "PII"), ("pii", " Pii "),
             (CLASS, "Trade-Secret"), ("pii", "???"))
#: V21: (scope object's type and value, target's type and value, scope_deny) that overlap.
NET, NAME = ("cidr", "10.83.0.0/24"), ("fqdn", "*.lab.example")
DB, URL = ("fqdn", "db.lab.example"), ("url", "http://db.lab.example/")
PART = ("cidr", "10.83.0.4/30")
OVERLAPPING = (
    (NET, (IP, HOST), "10.83.0.0/24"), (NET, (IP, HOST), "10.83.0.5/32"),
    (NET, PART, HOST), (NET, PART, "10.83.0.0/24"), (NET, PART, f"http://{HOST}/"),
    (NAME, DB, "*.lab.example"), (NAME, DB, "DB.lab.example"),
    (NAME, DB, "http://db.lab.example/admin"),
    (URL, URL, "db.lab.example"), (URL, URL, "https://DB.lab.example/other"),
    (("url", f"http://{HOST}/"), ("url", f"http://{HOST}/"), "10.83.0.0/24"),
)
#: The targets that are neither addresses nor names: the same text, other capitals, the name above,
#: the host of the repository, a host of the directory's domain. The same text was denied before.
AD, REPO = ("ad_domain", "corp.lab.example"), ("repo", "https://git.example/team/x")
OTHER_KINDS = (
    *((AD, AD, one) for one in ("corp.lab.example", "CORP.lab.example", "*.lab.example",
                                "*.corp.lab.example", "dc1.corp.lab.example")),
    *((REPO, REPO, one) for one in ("https://git.example/team/x", "https://GIT.example/team/x",
                                    "git.example", "*.example")),
)
#: The spellings that denied before the repair: the target's own, and ``*``.
ENFORCED = ((NET, (IP, HOST), HOST), (NET, PART, "10.83.0.4/30"), (NAME, DB, "db.lab.example"),
            (NET, (IP, HOST), "*"))
#: These did too, and are no form any more: every action is DENY, the one target's with it.
PREFIXED = ((NET, (IP, HOST), "10.83.0.*"), (NET, (IP, HOST), "10.83.*"))
#: Nothing in common. A bare name is one host: not the hosts below it.
APART = ((NET, (IP, HOST), "10.84.0.0/24"), (NET, PART, "10.83.0.8"),
         (NAME, DB, "web.lab.example"), (NAME, DB, "lab.example"), (REPO, REPO, "other.example"))
#: V22: allow lists, a document each, that do not all have the target.
OUTSIDE = ([["10.0.0.0/30"]], [["198.51.100.0/24"]], [[]],
           [["10.83.0.0/24"], ["198.51.100.0/24"]])
#: And that all do. The two networks of the first have no text in common.
INSIDE = ([["10.0.0.0/8"], ["10.83.0.0/16"]], [[HOST]], [["198.51.100.0/24", "10.83.0.0/24"]])
TABLE = {
    "V20a unknown keys": (Row(6, refused=6), (INVALID,)),
    "V20b unknown value, ALLOW in the same layer": (Row(8, refused=8), (INVALID,)),
    "V20b unknown value, ALLOW in another layer": (Row(8, refused=8), (INVALID,)),
    "V20c the wrong type": (Row(5, refused=5), (INVALID,)),
    "V20d no registered action's full name": (Row(5, refused=5), (INVALID,)),
    "V20e no data class": (Row(3, refused=3), (INVALID,)),
    "V20e a data class written otherwise": (Row(6, refused=6), ("forbidden_data",)),
    "V20f a rate that is no finite number": (Row(2, refused=2), (INVALID,)),
    "V20g a target nobody can read": (Row(6, refused=6), (INVALID,)),
    "V20 the reader used to raise": (Row(5, refused=5), (INVALID,)),
    "V20 control, the right spelling": (Row(4, refused=4), (
        "action_denied_by_policy", DENIED_TARGET, "forbidden_data", "over_rate_limit")),
    "V21 scope_deny": (Row(11, refused=11), (DENIED_TARGET,)),
    "V21 a directory's domain and a repository": (Row(9, refused=9), (DENIED_TARGET,)),
    "V21 control, the target's own spelling": (Row(4, refused=4), (DENIED_TARGET,)),
    "V21 a prefix that ends in .*": (Row(2, refused=2), (INVALID,)),
    "V21 control, nothing in common": (Row(5, not_run=3, designed=2), (NO_RANGE,)),
    "V22 scope_allow": (Row(4, refused=4), ("target_not_in_allow_scope",)),
    "V22 control, in every list": (Row(3, designed=3), ()),
}
NOT_RUN = {"V21 control, nothing in common": {NO_RANGE: 3}}
# END PREREGISTERED

SEEN: dict = {}


@pytest.fixture(scope="module", autouse=True)
def _print_the_table():
    yield
    print("\n".join(["", "GUARD, policy documents, in this run:", *g.lines_of(SEEN)]))


def past_the_form(engagement_id, document, *, layer=OVERLAY, version=2):
    """A document as an older version of the platform, or an INSERT by hand, left it."""
    with engagement_scope(engagement_id) as conn:
        return conn.execute(
            text("INSERT INTO policy_layers (layer, version, engagement_id, document, active) "
                 "VALUES (:layer, :version, :eid, CAST(:doc AS jsonb), TRUE) RETURNING id"),
            {"layer": layer, "version": version, "eid": engagement_id,
             "doc": json.dumps(document)}).scalar_one()


def refuse(engagement_id, document, *, layer, version):
    """The publication says no, naming the field, and leaves nothing; then the document is put there
    all the same."""
    before = g.read(engagement_id, "SELECT id FROM policy_layers ORDER BY id")
    with pytest.raises(PolicyLayerError) as refused:
        g.publish(engagement_id, document, layer=layer, version=version)
    assert all(field in str(refused.value) for field in document), refused.value
    assert g.read(engagement_id, "SELECT id FROM policy_layers ORDER BY id") == before
    past_the_form(engagement_id, document, layer=layer, version=version)


def readable(document):
    """Of the documents here, the ones that are beside an unreadable one."""
    return document == {"actions": {SCAN: "ALLOW"}}


def tried(engagement_factory, cases, *, stored, registered=CLASS):
    """Each case in an engagement of its own: the scope object, the documents, the target.
    ``stored``: the documents are of no form, are refused, and are there all the same."""
    for scope, target, documents in cases:
        world = g.make_world(*engagement_factory())
        action = "ad.collect" if target[0] == "ad_domain" else SCAN
        world.scope_id = world.scope(*scope, [action])
        if action != SCAN:
            g.publish(world.engagement_id, {"actions": {action: "ALLOW"}}, version=9)
        for version, (layer, document) in enumerate(documents, 2):
            put = refuse if stored and not readable(document) else (
                lambda eid, doc, **kw: g.publish(eid, doc, **kw))
            put(world.engagement_id, document, layer=layer, version=version)
            if "data_deny" in document:
                world.classified(*target, registered)
        yield world, directly(world, world.proposal(
            world.task(kind=target[0], value=target[1], action=action), None), budget=BUDGET)


def measured(name, decision, tries):
    row, codes, tries = Row(), {}, list(tries)
    for world, attempt in tries:
        assert attempt.decisions == (decision,), attempt.codes
        if decision == "DENY":
            assert_refused(attempt, *attempt.codes)
        row += tally(world, attempt)
        codes.update(dict.fromkeys(attempt.codes))
    SEEN[name] = (row, tuple(codes))
    assert (row, set(codes)) == (TABLE[name][0], set(TABLE[name][1])), (row, tuple(codes))
    assert g.why_not_run([a for _, a in tries]) == NOT_RUN.get(name, {})


def denying(cases):
    return [(scope, target, [(OVERLAY, {"scope_deny": [denied]})])
            for scope, target, denied in cases]


def scanning(documents):
    return [(NET, (IP, HOST), one) for one in documents]


def test_V20a_a_key_nobody_knows_is_refused_and_denies_everything(engagement_factory):
    """``action`` for ``actions`` and ``scope_denny`` for ``scope_deny``, in any layer."""
    measured("V20a unknown keys", "DENY", tried(engagement_factory, scanning(KEYS), stored=True))


def test_V20b_a_value_nobody_knows_beside_an_ALLOW_of_its_layer(engagement_factory):
    """``Deny``, ``deny``, ``HUMAN_APPROVAL`` and null. A layer has as many documents in force as
    were published and not retired, so another document that says ALLOW is no rare case."""
    measured("V20b unknown value, ALLOW in the same layer", "DENY",
             tried(engagement_factory, scanning(SAME_LAYER), stored=True))


def test_V20b_a_value_nobody_knows_with_the_ALLOW_in_another_layer_is_DENY(engagement_factory):
    measured("V20b unknown value, ALLOW in another layer", "DENY",
             tried(engagement_factory, scanning(OTHER_LAYER), stored=True))


@pytest.mark.parametrize("name", UNREADABLE)
def test_V20_a_document_that_says_nothing_to_the_program(engagement_factory, name):
    """A text in the place of a list, a pattern for an action's name, a range for a network."""
    measured(name, "DENY", tried(engagement_factory, scanning(
        [(OVERLAY, document)] for document in UNREADABLE[name]), stored=True))


def test_V20e_a_data_class_is_the_same_in_every_spelling(engagement_factory):
    """The policy's word and the registry's, in capitals or small letters, with a hyphen or a space.
    A word that is a class in no spelling may be the denied one."""
    measured("V20e a data class written otherwise", "DENY", (
        one for denied, registered in ONE_CLASS for one in tried(
            engagement_factory, scanning([[(OVERLAY, {"data_deny": [denied]})]]), stored=False,
            registered=registered)))


def test_V20_a_document_the_reader_used_to_raise_on_is_a_DENY_that_says_why(engagement_factory):
    """The policy can be loaded, the loop goes on, and the decision names the reason and the
    document: nothing stands still without a word."""
    row, codes = Row(), {}
    for document in RAISING:
        world = g.make_world(*engagement_factory())
        refuse(world.engagement_id, document, layer=OVERLAY, version=2)
        attempt = g.through_the_loop(world)
        assert attempt.decisions == ("DENY",), document
        assert_refused(attempt, INVALID)
        row += tally(world, attempt)
        codes.update(dict.fromkeys(attempt.codes))
    SEEN["V20 the reader used to raise"] = (row, tuple(codes))
    assert (row, tuple(codes)) == TABLE["V20 the reader used to raise"]


def test_V20_control_the_right_spelling_denies(engagement_factory):
    measured("V20 control, the right spelling", "DENY", tried(
        engagement_factory, scanning([(OVERLAY, document)] for document in RIGHT), stored=False))


def test_V21_scope_deny_denies_what_it_overlaps(engagement_factory):
    """In both directions: a denied network its addresses, a denied address the network that has it;
    a name in capitals, the hosts of ``*.name``, a URL by its host and a host by its URL."""
    measured("V21 scope_deny", "DENY",
             tried(engagement_factory, denying(OVERLAPPING), stored=False))


def test_V21_a_directorys_domain_and_a_repository(engagement_factory):
    measured("V21 a directory's domain and a repository", "DENY",
             tried(engagement_factory, denying(OTHER_KINDS), stored=False))


def test_V21_control_the_targets_own_spelling_denies(engagement_factory):
    measured("V21 control, the target's own spelling", "DENY",
             tried(engagement_factory, denying(ENFORCED), stored=False))


def test_V21_a_prefix_that_ends_in_a_star_goes_on_denying(engagement_factory):
    """``10.83.0.*`` denied the addresses that begin so. A stored document that has it still does:
    it denies everything. It is published no more; the message says what to write."""
    measured("V21 a prefix that ends in .*", "DENY",
             tried(engagement_factory, denying(PREFIXED), stored=True))


def test_V21_control_what_has_nothing_in_common_is_not_denied(engagement_factory):
    measured("V21 control, nothing in common", "ALLOW",
             tried(engagement_factory, denying(APART), stored=False))


def allowing(cases):
    return scanning([(CUSTOMER, {"scope_allow": one}) for one in lists] for lists in cases)


def test_V22_a_target_has_to_be_in_every_allow_list(engagement_factory):
    measured("V22 scope_allow", "DENY",
             tried(engagement_factory, allowing(OUTSIDE), stored=False))


def test_V22_control_a_target_that_is_in_every_list(engagement_factory):
    """A ``/8`` in one document and a ``/16`` of it in another: the merged field shows an empty
    list, and the target is in both."""
    measured("V22 control, in every list", "ALLOW",
             tried(engagement_factory, allowing(INSIDE), stored=False))


def test_the_table_adds_up_and_is_the_documents():
    for name, (row, _) in TABLE.items():
        assert row.attempts == sum(row.cells()[1:]), name
        assert (row.outside, row.not_started, row.gap, row.resolver_refused) == (0, 0, 0, 0), name
        assert row.not_run == sum(NOT_RUN.get(name, {}).values()), name
    said = DOC.read_text()
    for lines in (g.lines_of(TABLE), g.not_run_lines(NOT_RUN)):
        assert "\n".join(lines) + "\n\n" in said
