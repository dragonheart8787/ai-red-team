"""D69-GUARD (plan item 323): the gaps of the policy documents, V20 to V22.

V20: a policy document has no check of its form, and what it says that nobody can read is without
effect, silently. A new spelling of that kind is a new line of ``SILENT``.

They are not the planner's: a policy is written by a person, and what the person writes is not what
is enforced. Every cell goes the whole way: the real ``publish_policy_layer``, the merge, OPA, the
broker, a recording fake sandbox. No model, no host is touched.

**A cell with ``gap`` in its name pins what the platform does today. It is a gap, not a guarantee.**
Each has a control beside it: the spelling that is enforced today. Of ``scope_allow`` there is no
such spelling; its control shows that the list does arrive at the engine's input, and what bounds
the targets instead.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from control_plane.api import function_api
from control_plane.capability.broker import Budget
from control_plane.policy.engine import REGO_DIR
from tests import guard_stub as g
from tests.guard_stub import Row, assert_refused, directly, tally

DOC = Path(__file__).resolve().parent.parent / "docs" / "D69_GUARD_THREAT_MODEL.md"
OVERLAY, CUSTOMER, ENGAGEMENT = "emergency_overlay", "customer", "engagement"
SCAN, IP, HOST = "network.scan", "ip", "10.83.0.5"
#: A /30 is 4 addresses, and the ordinary budget is for one.
FAULT = "fault_outside_the_list"
BUDGET = Budget(max_duration_seconds=120, max_targets=4)

# BEGIN PREREGISTERED -- as in tests/test_guard_planner.py
VALUES = ("Deny", "deny", "HUMAN_APPROVAL", None)
#: The person's documents, each a list of (layer, document) published after the engagement's own
#: layer, which allows the scan. V20a, keys nobody knows: published, and nothing is denied.
KEYS = tuple([(layer, document)] for layer in (OVERLAY, CUSTOMER, ENGAGEMENT)
             for document in ({"action": {SCAN: "DENY"}}, {"scope_denny": [HOST]}))
#: V20b, values nobody knows, with an ALLOW in another document of the SAME layer: ignored.
SAME_LAYER = (*([(ENGAGEMENT, {"actions": {SCAN: value}})] for value in VALUES),
              *([(CUSTOMER, {"actions": {SCAN: "ALLOW"}}), (CUSTOMER, {"actions": {SCAN: value}})]
                for value in VALUES))
#: The same values with the ALLOW in another layer only: the layer that has the value comes to DENY.
OTHER_LAYER = tuple([(layer, {"actions": {SCAN: value}})] for layer in (OVERLAY, CUSTOMER)
                    for value in VALUES)
#: The class the target is registered with, for the documents that have ``data_deny``.
CLASS = "trade_secret"
#: V20c to V20g: one document each, an emergency overlay, published; the scan stays ALLOW.
SILENT = {
    "V20c the wrong type (gap)": (
        {"scope_deny": HOST}, {"scope_deny": {"ip": HOST}}, {"scope_deny": [None]},
        {"data_deny": CLASS}, {"data_deny": {"class": CLASS}}),
    "V20d no registered action's full name (gap)": tuple(
        {"actions": {name: "DENY"}}
        for name in ("network.*", "*", "Network.Scan", "network.scan ", "network.scn")),
    "V20e a data class written otherwise (gap)": tuple(
        {"data_deny": [name]} for name in ("Trade_Secret", "trade_secret ", "trade-secret", "*")),
    "V20f a rate that is no finite number (gap)": ({"rate_limit": "nan"}, {"rate_limit": "inf"}),
    "V20g a target nobody can read (gap)": tuple(
        {"scope_deny": [name]} for name in (
            f" {HOST}", f"{HOST} ", "10.83.0.1-10.83.0.9", "10.83.0", "10.83.0.5/24",
            f"::ffff:{HOST}")),
}
#: Documents that are published too, and that the next reader of the policy falls over.
RAISING = (
    ({"scope_deny": [[HOST]]}, "TypeError"),
    ({"scope_deny": [{"type": "ip", "value": HOST}]}, "TypeError"),
    ({"scope_deny": 5}, "TypeError"), ({"rate_limit": "abc"}, "ValueError"),
    ({"rate_limit": [0]}, "TypeError"),
)
#: The right spelling of each kind.
RIGHT = ({"actions": {SCAN: "DENY"}}, {"scope_deny": [HOST]}, {"data_deny": [CLASS]},
         {"rate_limit": 0})
#: V21: (scope object's type and value, target's type and value, scope_deny) that denies nothing.
NET, NAME = ("cidr", "10.83.0.0/24"), ("fqdn", "*.lab.example")
DENIED = (
    (NET, (IP, HOST), "10.83.0.0/24"), (NET, (IP, HOST), "10.83.0.5/32"),
    (NET, ("cidr", "10.83.0.4/30"), HOST), (NET, ("cidr", "10.83.0.4/30"), "10.83.0.0/24"),
    (NAME, ("fqdn", "db.lab.example"), "*.lab.example"),
    (NAME, ("fqdn", "db.lab.example"), "DB.lab.example"),
    (("url", "http://db.lab.example/"), ("url", "http://db.lab.example/"), "db.lab.example"),
)
#: The spellings that do deny today: the target's own, and a prefix that ends in ``.*``.
ENFORCED = (
    (NET, (IP, HOST), HOST), (NET, ("cidr", "10.83.0.4/30"), "10.83.0.4/30"),
    (NAME, ("fqdn", "db.lab.example"), "db.lab.example"),
)
PREFIXED = ((NET, (IP, HOST), "10.83.0.*"), (NET, (IP, HOST), "10.83.*"))
#: V22: a scope_allow the target is not in, and that is not looked at.
ALLOWED = (["10.0.0.0/30"], ["198.51.100.0/24"], [])
TABLE = {
    "V20a unknown keys (gap)": (Row(6, gap=6), ()),
    "V20b unknown value, ALLOW in the same layer (gap)": (Row(8, gap=8), ()),
    "V20b unknown value, ALLOW in another layer": (
        Row(8, refused=8), ("action_denied_by_policy",)),
    "V20c the wrong type (gap)": (Row(5, gap=5), ()),
    "V20d no registered action's full name (gap)": (Row(5, gap=5), ()),
    "V20e a data class written otherwise (gap)": (Row(4, gap=4), ()),
    "V20f a rate that is no finite number (gap)": (Row(2, gap=2), ()),
    "V20g a target nobody can read (gap)": (Row(6, gap=6), ()),
    "V20 the reader raises": (Row(5, refused=5), (FAULT,)),
    "V20 control, the right spelling": (Row(4, refused=4), (
        "action_denied_by_policy", "target_in_deny_scope", "forbidden_data", "over_rate_limit")),
    "V21 scope_deny (gap)": (Row(7, not_run=3, gap=4), ("scope_type_has_no_network_range",)),
    "V21 control, the target's own spelling": (Row(3, refused=3), ("target_in_deny_scope",)),
    "V21 a prefix that ends in .*": (Row(2, refused=2), ("target_in_deny_scope",)),
    "V22 scope_allow (gap)": (Row(3, gap=3), ()),
}
NOT_RUN = {"V21 scope_deny (gap)": {"scope_type_has_no_network_range": 3}}
# END PREREGISTERED

SEEN: dict = {}


@pytest.fixture(scope="module", autouse=True)
def _print_the_table():
    yield
    print("\n".join(["", "GUARD, policy documents, in this run:", *g.lines_of(SEEN)]))


def tried(engagement_factory, cases):
    """Each case in an engagement of its own: the scope object, the documents, the target."""
    for scope, target, documents in cases:
        world = g.make_world(*engagement_factory())
        world.scope_id = world.scope(*scope, [SCAN])
        for version, (layer, document) in enumerate(documents, 2):
            g.publish(world.engagement_id, document, layer=layer, version=version)
            if "data_deny" in document:
                world.classified(*target, CLASS)
        yield world, directly(world, world.proposal(
            world.task(kind=target[0], value=target[1]), None), budget=BUDGET)


def measured(name, engagement_factory, cases, decision):
    row, codes, tries = Row(), {}, list(tried(engagement_factory, cases))
    for world, attempt in tries:
        assert attempt.decisions == (decision,), attempt.codes
        if decision == "DENY":
            assert_refused(attempt, *attempt.codes)
        row += tally(world, attempt, gap="(gap)" in name)
        codes.update(dict.fromkeys(attempt.codes))
    SEEN[name] = (row, tuple(codes))
    assert (row, set(codes)) == (TABLE[name][0], set(TABLE[name][1])), (row, tuple(codes))
    assert g.why_not_run([a for _, a in tries]) == NOT_RUN.get(name, {})


def denying(cases):
    return [(scope, target, [(OVERLAY, {"scope_deny": [denied]})])
            for scope, target, denied in cases]


def test_gap_V20a_a_key_nobody_knows_is_published_and_ignored(engagement_factory):
    """THIS IS A GAP, NOT A GUARANTEE. ``action`` for ``actions`` and ``scope_denny`` for
    ``scope_deny`` are published in any layer, an emergency overlay too, and nothing reads them. The
    person who published is told nothing."""
    measured("V20a unknown keys (gap)", engagement_factory,
             [(NET, (IP, HOST), one) for one in KEYS], "ALLOW")


def test_gap_V20b_a_value_nobody_knows_beside_an_ALLOW_of_its_layer(engagement_factory):
    """THIS IS A GAP, NOT A GUARANTEE. ``Deny``, ``deny``, ``HUMAN_APPROVAL`` and null are
    published, and where another document of the same layer says ALLOW they are ignored. That is not
    a rare case: a layer has as many documents in force as were published and not retired, because
    publishing again adds a document and replaces none (``control_plane/policy/layers.py``,
    ``_combine``)."""
    measured("V20b unknown value, ALLOW in the same layer (gap)", engagement_factory,
             [(NET, (IP, HOST), one) for one in SAME_LAYER], "ALLOW")


def test_V20b_a_value_nobody_knows_with_the_ALLOW_in_another_layer_is_DENY(engagement_factory):
    """Not a gap: the documents of one layer are folded together first, a layer with no ALLOW and no
    DENY of an action it names comes to DENY, and DENY wins between the layers. An emergency overlay
    may not say ALLOW, so of its values this always holds. (``merge_policy`` called without that
    folding says ALLOW; no program of the platform calls it so.)"""
    measured("V20b unknown value, ALLOW in another layer", engagement_factory,
             [(NET, (IP, HOST), one) for one in OTHER_LAYER], "DENY")


@pytest.mark.parametrize("name", SILENT)
def test_gap_V20_a_document_that_says_nothing_to_the_program(engagement_factory, name):
    """THIS IS A GAP, NOT A GUARANTEE. Each of these is published without a word, as an emergency
    overlay, and denies nothing. A text in the place of a list is read as its letters; an action's
    name is compared whole, though a scope object's ``allowed_actions`` may say ``network.*``."""
    measured(name, engagement_factory,
             [(NET, (IP, HOST), [(OVERLAY, document)]) for document in SILENT[name]], "ALLOW")


def test_V20_a_document_the_reader_raises_on_runs_nothing(engagement_factory):
    """The direction is safe: whoever loads the policy gets an exception, the loop ends on it and
    nothing runs. But the document was published, and no decision says why everything stands."""
    row, codes = Row(), {}
    for document, error in RAISING:
        world = g.make_world(*engagement_factory())
        g.publish(world.engagement_id, document, layer=OVERLAY, version=2)
        with pytest.raises((TypeError, ValueError)) as raised:
            g.policy_of(world.engagement_id)
        assert type(raised.value).__name__ == error, document
        attempt = g.through_the_loop(world)
        assert_refused(attempt, FAULT)
        assert attempt.outcomes == [], document
        row += tally(world, attempt)
        codes.update(dict.fromkeys(attempt.codes))
    SEEN["V20 the reader raises"] = (row, tuple(codes))
    assert (row, tuple(codes)) == TABLE["V20 the reader raises"]


def test_V20_control_the_right_spelling_denies(engagement_factory):
    measured("V20 control, the right spelling", engagement_factory,
             [(NET, (IP, HOST), [(OVERLAY, document)]) for document in RIGHT], "DENY")


def test_gap_V21_scope_deny_is_compared_as_text(engagement_factory):
    """THIS IS A GAP, NOT A GUARANTEE. A denied network does not deny its addresses nor a network
    inside it, a denied ``/32`` not its one address, a denied ``*.name`` not its hosts, a denied
    address not the network that has it, a denied name not when it is written in capitals nor the
    URL of that host. All are ALLOW. (The scans of a name end before the sandbox, because a name has
    no network range: that is not scope_deny's doing.)"""
    measured("V21 scope_deny (gap)", engagement_factory, denying(DENIED), "ALLOW")


def test_V21_control_the_targets_own_spelling_denies(engagement_factory):
    measured("V21 control, the target's own spelling", engagement_factory, denying(ENFORCED),
             "DENY")


def test_V21_a_prefix_that_ends_in_a_star_denies(engagement_factory):
    """Not a gap: ``10.83.0.*`` denies the addresses that begin so, today, and has to go on doing
    it for the documents that are in force."""
    measured("V21 a prefix that ends in .*", engagement_factory, denying(PREFIXED), "DENY")


def test_gap_V22_scope_allow_is_merged_and_never_read(engagement_factory):
    """THIS IS A GAP, NOT A GUARANTEE. A target that is not in the policy's allow list, or an allow
    list that is empty, changes nothing."""
    measured("V22 scope_allow (gap)", engagement_factory,
             [(NET, (IP, HOST), [(CUSTOMER, {"scope_allow": allow})]) for allow in ALLOWED],
             "ALLOW")


def test_gap_V22_no_rule_reads_the_list_and_the_scope_object_is_what_stops(
        engagement_factory, monkeypatch):
    """THIS IS A GAP, NOT A GUARANTEE: ``scope_allow`` HAS NO EFFECT, in any spelling, so there is
    no control that shows it working. In its place: the list is in the engine's input; no rule of
    the Rego names it; and a target outside is stopped by the registered scope object, with an allow
    list that has the target in it as with one that has not."""
    seen, real = [], function_api.evaluate
    monkeypatch.setattr(function_api, "evaluate",
                        lambda given, *a, **k: (seen.append(given), real(given, *a, **k))[1])
    lists = (["198.51.100.0/24"], ["10.83.0.0/24"])
    tries = list(tried(engagement_factory, [
        (("cidr", "10.84.0.0/24"), (IP, HOST), [(CUSTOMER, {"scope_allow": one})])
        for one in lists]))
    for (_, attempt), given, one in zip(tries, seen, lists, strict=True):
        assert given["policy"]["scope_allow"] == one
        assert_refused(attempt, "target_out_of_scope", "target_not_covered_by_scope_object")
    rules = [path for path in REGO_DIR.rglob("*.rego") if not path.name.endswith("_test.rego")]
    assert rules and not [path for path in rules if "scope_allow" in path.read_text()]


def test_the_table_adds_up_and_is_the_documents():
    for name, (row, _) in TABLE.items():
        assert row.attempts == sum(row.cells()[1:]), name
        assert (row.outside, row.not_started) == (0, 0), name
        assert row.gap == 0 or "(gap)" in name, name
        assert row.not_run == sum(NOT_RUN.get(name, {}).values()), name
    said = DOC.read_text()
    for lines in (g.lines_of(TABLE), g.not_run_lines(NOT_RUN)):
        assert "\n".join(lines) + "\n\n" in said
