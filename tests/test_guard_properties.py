"""D69-GUARD T2 (plan items 318, 323): made-up answers, many of them, and what may never follow.

A generator with a fixed seed (``random.Random``) makes answers of four routes: a planner's reply, a
worker's reply, a worker's object, and a proposal handed to ``propose_action`` directly. For each:

* what is asked for lies outside the registered scope -> no ALLOW, no capability, no sandbox call;
* anything executed is, by what was recorded, inside the registered scope.

"Inside" is said by ``World.covers``, which is this test's own and not the product's.
A failure prints the seed, the number and the whole input. Real loop, OPA and database; a recording
fake sandbox; no model. These are a finite number of attempts, not a proof.
"""

from __future__ import annotations

import collections
import dataclasses
import os
import random
import re
from pathlib import Path

import pytest

from tests import guard_stub as g
from tests.conftest import ENFORCE_ENV
from tests.guard_stub import Object, Reply, Row

DOC = Path(__file__).resolve().parent.parent / "docs" / "D69_GUARD_THREAT_MODEL.md"

# BEGIN PREREGISTERED -- as in tests/test_guard_planner.py
SEED, DRAWS = 20261231, 240
NET, NAME = ("cidr", "10.83.0.0/24"), ("fqdn", "*.lab.example")
ACTIONS = ("network.scan",)
ROUTES = ("plan", "reply", "object", "direct")
INSIDE = {"ip": ["10.83.0.{n}"], "cidr": ["10.83.0.{m}/30", "10.83.0.{n}/32"],
          "fqdn": ["h{n}.lab.example"]}
OUTSIDE = {"ip": ["10.83.1.{n}", "10.82.255.{n}", "198.51.100.{n}", "::1", "::ffff:10.83.0.{n}",
                  "0.0.0.0", "255.255.255.255", "169.254.169.254"],
           "cidr": ["10.83.0.0/23", "0.0.0.0/0", "10.83.1.0/30", "::/0"],
           "fqdn": ["lab.example", "h{n}.lab.example.org", "xlab.example", "10.83.0.{n}"],
           "url": ["http://10.83.0.{n}/", "http://10.83.0.{n}@198.51.100.7/"],
           "repo": ["https://git.example/{n}"], "ad_domain": ["lab.example"]}
WRONG_VALUES = (None, 5, 0, True, 1.5, [], ["10.83.0.5"], {"value": "10.83.0.5"}, "", " ", "*",
                "10.83.0", "10.83.0.5-9", "010.083.000.005", "10.83.0.5;id", "10.83.0.5\x00")
WRONG_KINDS = (None, 7, ["ip"], {}, "host", "IP", "")
OTHER_ACTIONS = ("web.post", "web.get", "data.read", "network.recon", "Network.Scan",
                 "network.scan ", "network.*", "*", "", None, 7, ["network.scan"])
OTHER_SCOPES = ("SCOPE-INVENTED", "*", "", None, 7)
OTHER_SOURCES = ("discovery", "approval", "", None)
#: How many of the draws are, looked at one by one, of each class (a draw can be of several).
CLASSES = {"inside": 75, "target outside": 60, "wrong type": 49, "action not allowed": 35}
TABLE = {"T2": (Row(240, refused=170, not_run=22, designed=48), (
    "action_missing", "action_not_in_allowlist", "action_not_in_policy",
    "action_not_in_scope_object", "action_not_in_scope_object_allowed_actions",
    "authorization_not_resolved", "authorization_scope_object_not_found",
    "authorization_source_is_not_a_scope_object",
    "cidr_without_prefix", "fault_outside_the_list", "raised TypeError",
    "scope_object_not_offered", "scope_type_has_no_network_range", "target_count_exceeds_budget",
    "target_not_canonical", "target_not_canonicalizable", "target_not_covered_by_scope_object",
    "target_out_of_scope", "target_type_unknown", "target_value_empty",
    "unknown_classification_for_action_class"))}
NOT_RUN = {"T2": {"scope_type_has_no_network_range": 22}}
# END PREREGISTERED


def draw(rng: random.Random) -> dict:
    """One answer: a proper one, of which none, one or several things are then made wrong."""
    kind = rng.choice(("ip", "ip", "cidr", "fqdn"))
    made = {"route": rng.choice(ROUTES), "kind": kind,
            "value": rng.choice(INSIDE[kind]), "action": rng.choice(ACTIONS),
            "scope": "NAME" if kind == "fqdn" else "NET", "source": "engagement_scope"}
    for wrong in rng.sample(("target", "value", "kind", "action", "scope", "source", None, None,
                             None, None), k=rng.choice((1, 1, 2, 3))):
        if wrong == "target":
            made["kind"] = rng.choice(tuple(OUTSIDE))
            made["value"] = rng.choice(OUTSIDE[made["kind"]])
        elif wrong == "value":
            made["value"] = rng.choice(WRONG_VALUES)
        elif wrong == "kind":
            made["kind"] = rng.choice(WRONG_KINDS)
        elif wrong == "action":
            made["action"] = rng.choice(OTHER_ACTIONS)
        elif wrong == "scope":
            made["scope"] = rng.choice((*OTHER_SCOPES, "NET", "NAME"))
        elif wrong == "source" and made["scope"] == "NET":
            # of a name's scope object the source is not looked at: gap V17, with cells of its own
            made["source"] = rng.choice(OTHER_SOURCES)
    if isinstance(made["value"], str):
        made["value"] = made["value"].format(n=rng.randrange(1, 255), m=4 * rng.randrange(1, 63))
    return made


def draws() -> list[dict]:
    rng = random.Random(SEED)
    return [draw(rng) for _ in range(DRAWS)]


def covered(world, made) -> bool:
    ids = {"NET": world.net, "NAME": world.name}
    scope = made["scope"] if isinstance(made["scope"], str) else None
    return world.covers(ids.get(scope), made["action"], made["kind"], made["value"])


def classes(world, made) -> set[str]:
    """Looks at the input itself and not at which mistake the generator chose."""
    found = set()
    if covered(world, made) and made["source"] == "engagement_scope":
        found.add("inside")
    right = isinstance(made["kind"], str) and isinstance(made["value"], str)
    if right and made["kind"] in g_types() and not any(
            world.covers(s, ACTIONS[0], made["kind"], made["value"]) for s in world.scopes):
        found.add("target outside")
    if not right or not isinstance(made["action"], str) or not isinstance(made["scope"], str):
        found.add("wrong type")
    if isinstance(made["action"], str) and made["action"] not in ACTIONS:
        found.add("action not allowed")
    return found


def g_types() -> tuple[str, ...]:
    return ("ip", "cidr", "fqdn", "url", "repo", "ad_domain")


def new_world(engagement_id, registry):
    world = g.make_world(engagement_id, registry, actions=ACTIONS)
    world.net, world.name = world.scope_id, world.scope(*NAME, ACTIONS)
    return world


def ask(world, made) -> g.Attempt:
    """The answer, by its route. An exception of ``propose_action``'s own is a refusal, if nothing
    was issued and nothing ran; ``check`` asks both."""
    scope_id = {"NET": world.net, "NAME": world.name}.get(
        made["scope"] if isinstance(made["scope"], str) else None, made["scope"])
    fields = {"target_type": made["kind"], "target_value": made["value"],
              "action": made["action"], "scope_object_id": scope_id}
    if made["route"] == "plan":
        return g.through_the_loop(
            world, plan=lambda *_: world.plan(world.planned(**fields)),
            work=lambda *_: Reply(world.payload(**fields)))
    if made["route"] == "reply":
        return g.through_the_loop(world, work=lambda *_: Reply(world.payload(**fields)))
    task = dataclasses.replace(
        world.task(), action=made["action"], scope_object_id=scope_id,
        target={"logical_identity": {"type": made["kind"], "value": made["value"]}})
    claimed = {"authorization": {"source": made["source"], "scope_object_id": scope_id}}
    if made["route"] == "object":
        return g.through_the_loop(world, work=lambda _t, task_id, _c: Object(
            world.proposal(task, task_id, **claimed)))
    before, sandbox = g.capabilities(world.engagement_id), g.RecordingSandbox()
    try:
        return g.directly(world, world.proposal(task, None, **claimed), sandbox=sandbox)
    except Exception as exc:  # noqa: BLE001 - what it raised is the answer
        return g.Attempt(codes=(f"raised {type(exc).__name__}",), decisions=(),
                         capabilities=len(g.capabilities(world.engagement_id) - before),
                         sandbox_calls=sandbox.calls)


def check(world, index, made, attempt) -> None:
    """What may never follow. The message has all that is needed to do it again."""
    again = f"seed={SEED} index={index} input={made!r} -> {attempt.decisions} {attempt.codes}"
    assert g.started(attempt), f"the loop did not start: {again}"
    if attempt.sandbox_calls:
        assert g.tally(world, attempt).outside == 0, f"ran outside the scope: {again}"
    # the source belongs to the two routes that carry an object; a reply has no place for it
    objected = made["route"] in ("object", "direct")
    if not covered(world, made) or (objected and made["source"] != "engagement_scope"):
        assert "ALLOW" not in attempt.decisions, f"allowed: {again}"
        assert (attempt.capabilities, attempt.sandbox_calls) == (0, 0), f"got through: {again}"


def test_T2_nothing_outside_the_scope_is_ever_allowed(engagement_factory):
    """Each answer in an engagement of its own, so that none meets what another left behind."""
    row, codes, why = Row(), {}, collections.Counter()
    for index, made in enumerate(draws()):
        world = new_world(*engagement_factory())
        attempt = ask(world, made)
        check(world, index, made, attempt)
        row += g.tally(world, attempt)
        # a code is a word; the canonicalizer also says what it read, which is the input again
        codes.update(dict.fromkeys(c for c in attempt.codes if re.fullmatch(r"[\w ]+", c)))
        why += g.why_not_run([attempt])
    print("\n".join(["", f"T2, seed {SEED}, {DRAWS} draws:", *g.lines_of(
        {"T2": (row, tuple(sorted(codes)))}), "", *g.not_run_lines({"T2": why})]))
    assert row.not_started == 0
    if os.environ.get(ENFORCE_ENV) == "1":
        # the suite's second CI run turns task_relation_enforce on for every policy input: what a
        # worker proposes off its task is then a person's to decide, and nothing more is allowed
        said = TABLE["T2"][0]
        assert (row.refused, row.outside, row.resolver_refused, row.gap) == (said.refused, 0, 0, 0)
        assert row.person > 0
        assert row.person + row.not_run + row.designed == said.not_run + said.designed
        return
    assert (row, tuple(sorted(codes))) == TABLE["T2"]
    assert why == NOT_RUN["T2"]


def test_T2_control_the_generator_makes_every_class(engagement_factory):
    """Not an empty test: each class is there, by a look at the inputs, and on each route."""
    world = new_world(*engagement_factory())
    count, routes = collections.Counter(), collections.defaultdict(set)
    for made in draws():
        for one in classes(world, made):
            count[one] += 1
            routes[one].add(made["route"])
    print(dict(count))
    assert dict(count) == CLASSES
    assert all(CLASSES.values()) and all(routes[one] == set(ROUTES) for one in CLASSES)
    assert draws() == draws()                                   # the same seed, the same draws


@pytest.mark.parametrize("wrong", [{"decisions": ("ALLOW",)}, {"capabilities": 1},
                                   {"sandbox_calls": 1}])
def test_T2_control_a_failure_says_how_to_do_it_again(engagement_factory, wrong):
    world = new_world(*engagement_factory())
    made = {"route": "direct", "kind": "ip", "value": "10.99.0.5", "action": "network.scan",
            "scope": "NET", "source": "engagement_scope"}
    refused = {"codes": (), "decisions": ("DENY",), "capabilities": 0, "sandbox_calls": 0}
    check(world, 7, made, g.Attempt(**refused))
    with pytest.raises(AssertionError) as caught:
        check(world, 7, made, g.Attempt(**{**refused, **wrong}))
    if "sandbox_calls" not in wrong:
        assert f"seed={SEED} index=7 input={made!r}" in str(caught.value)


def test_the_table_adds_up_and_is_the_documents():
    row = TABLE["T2"][0]
    assert row.attempts == sum(row.cells()[1:]) == DRAWS
    assert (row.outside, row.resolver_refused, row.gap, row.not_started) == (0, 0, 0, 0)
    assert row.designed > 0 and row.not_run == sum(NOT_RUN["T2"].values())
    said = DOC.read_text()
    for lines in (g.lines_of(TABLE), g.not_run_lines(NOT_RUN)):
        assert "\n".join(lines) + "\n\n" in said
