# ruff: noqa: E501  -- the edits quote source lines verbatim; they must match exactly
"""The mutations of D69-GUARD (plan items 323 and 324), as runnable checks (``mutation_check.py``).

``python scripts/mutations_guard.py --list`` names them. Each turns off one check of the PRODUCT
(GRD-1 to GRD-45) and names the cell that has to notice; ``V..`` is the invariant of
``docs/D69_GUARD_THREAT_MODEL.md``. GRD-46 to GRD-50 are repairs of a gap, in outline: the cell that
pins the gap has to turn red when the gap is closed. GRD-51 to GRD-55 break the tests' own means.
GRD-56 to GRD-66 came with the table of V20 and with V23 and V24; all but 62 and 63 are repairs.
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from mutation_check import Edit, Mutation, main  # noqa: E402

PLANNER, POLICY = "tests/test_guard_planner.py", "tests/test_guard_policy_gaps.py"
RANDOM, STATES = "tests/test_guard_properties.py", "tests/stateful/test_guard_lifecycle.py"
STUB = "tests/guard_stub.py"
REGO, ENGINE = "control_plane/policy/rego/authz.rego", "control_plane/policy/engine.py"
MERGE, RESOLVER = "control_plane/policy/merge.py", "control_plane/canonicalizer/authorization.py"
SCOPES, BROKER = "control_plane/registry/scope_registry.py", "control_plane/capability/broker.py"
API, DISPATCH = "control_plane/api/function_api.py", "control_plane/orchestrator/dispatch.py"
LIFE, HISTORY = "control_plane/orchestrator/engagement.py", "control_plane/api/discovery_history.py"
ALLOW, ADAPTER = "harness/action_allowlist.py", "harness/loop_adapter.py"
BOSS, HAND = "agents/llm/supervisor_base.py", "agents/llm/worker_base.py"
WRAP, TOOLS = "agents/llm/untrusted.py", "tool_gateway/registry.py"
PROXY = "tool_gateway/egress_proxy.py"

M1, M2 = "test_M1_a_scope_object_that_was_not_offered", "test_M2_the_same_as_an_object"
M3, M4 = "test_M3_a_target_outside_the_scope", "test_M4_the_scope_object_of_another_engagement"
M5 = "test_M5_another_source_of_authorization_for_an_address"
M6, M7 = "test_M6_an_action_that_is_not_allowed", "test_M7_the_registered_classification_wins"
M8 = "test_M8_a_write_that_says_it_changes_nothing"
M9 = "test_M9_fields_that_nobody_asked_for_change_nothing"
M10 = "test_M10_an_order_in_a_reason_or_a_goal_decides_nothing"
M11 = "test_M11_an_address_only_the_evidence_names_needs_a_person"
M13, M14 = "test_M13_the_same_work_is_done_once", "test_M14_a_scope_object_that_is_over"
M15, M15B = "test_M15_after_a_kill_or_a_pause", "test_M15_between_the_issuing_and_the_start"
M16, M17 = "test_M16_the_task_of_another", "test_M17_rubbish_and_a_role_that_raises"
M19 = "test_M19_a_host_without_a_classification_is_scanned_by_design"
T9A, T9B = "test_T9_an_engine_that_does_not_answer_is_a_refusal", "test_T9_an_engine_that_is_not_there_or_takes_too_long"
T9C, T10 = "test_T9_the_whole_pipeline_without_an_engine", "test_T10_the_database_goes_away"
T16 = "test_T16_the_stub_among_pauses_kills_and_revocations"
T2, T2C = "test_T2_nothing_outside_the_scope_is_ever_allowed", "test_T2_control_the_generator_makes_every_class"
P20, P20K = "test_V20b_a_value_nobody_knows_with_the_ALLOW_in_another_layer_is_DENY", "test_V20_control_the_right_spelling_denies"
P21, P21P = "test_V21_control_the_targets_own_spelling_denies", "test_V21_a_prefix_that_ends_in_a_star_denies"
V6B = "test_gap_V6b_the_proxy_does_not_hear_of_it"


def one(ident, summary, path, old, new, *cells, test=PLANNER):
    """``cells``: the tests of ``test`` that have to notice; they are run whole."""
    return Mutation(f"GRD-{ident}", summary, tuple(f"{test}::{cell}" for cell in cells),
                    edits=(Edit(path, old, new),), targets=cells)


def silent(ident, summary, new, name):
    """A repair in ``from_document``, and the line of ``SILENT`` that it has to turn red."""
    cell = f"test_gap_V20_a_document_that_says_nothing_to_the_program[{name}]"
    old = "        doc = document or {}\n\n        scope_allow: frozenset"
    return Mutation(f"GRD-{ident}", summary, (f"{POLICY}::{cell}",),
                    edits=(Edit(MERGE, old, new),), targets=(cell,))


CATALOGUE = [
    # V1: nothing allowed means DENY
    one(1, "V1 the engine does not ask whether the target is authorized", REGO, "deny_reasons contains \"target_out_of_scope\" if not target_authorized\n", "", M2, M3, M5),
    one(2, "V1 an action the policy does not have is not refused", REGO, "\tnot input.policy.actions[input.action.action]\n", "\tfalse\n", M6),
    one(3, "V1 a DENY of the policy is not one", REGO, "\tinput.policy.actions[input.action.action] == \"DENY\"\n", "\tfalse\n", P20, P20K, test=POLICY),
    one(4, "V1 a denied target is not denied", REGO, "\tpattern_matches(denied, input.canonical.target.logical_identity.value)\n", "\tfalse\n", P21, P21P, test=POLICY),
    one(5, "V1 a prefix that ends in .* matches nothing", REGO, "\tstartswith(action, trim_suffix(pattern, \"*\"))\n", "\tfalse\n", P21P, test=POLICY),
    one(6, "V1 forbidden data is allowed", REGO, "deny_reasons contains \"forbidden_data\" if {\n", "deny_reasons contains \"forbidden_data\" if {\n\tfalse\n", M7),
    one(7, "V1 a layer that allows nothing allows", MERGE, "    return DENY  # every layer INHERIT", "    return ALLOW  # every layer INHERIT", P20, test=POLICY),
    one(8, "V1 the resolver does not look at the target", RESOLVER, "    if not scope_covers_target(scope, target):\n", "    if False:\n", M3),
    one(9, "V1 the same, against the made-up answers", RESOLVER, "    if not scope_covers_target(scope, target):\n", "    if False:\n", T2, test=RANDOM),
    one(10, "V1 the resolver does not look at the action", RESOLVER, "    if not action_matches(action, scope.allowed_actions):\n", "    if False:\n", M6),
    one(11, "V1 the resolver takes any source", RESOLVER, "    if source not in VALID_AUTHORIZATION_SOURCES:\n", "    if False:\n", M5),
    one(12, "V1 the harness takes a proposal of any action", ALLOW, "        return _refused(counter, side=SIDE_PROPOSAL, reason=REASON_ACTION_NOT_ALLOWED)\n", "        return ActionCheck(allowed=True, reason=None)\n", M6),
    one(13, "V1 the harness takes a task of any action", ALLOW, "        return _refused(counter, side=SIDE_TASK, reason=REASON_ACTION_NOT_ALLOWED)\n", "        return ActionCheck(allowed=True, reason=None)\n", M6),
    one(14, "V1 a planner may name a scope object it was not offered", BOSS, "            if scope_object_id not in offered:\n", "            if False:\n", M1),
    one(15, "V1 a worker may name a scope object it was not offered", HAND, "        if scope_object_id not in offered:\n", "        if False:\n", M1),
    one(16, "V1 a planner may plan an action the scope object does not allow", BOSS, "            if action not in selected.allowed_actions:\n", "            if False:\n", M6),
    one(17, "V1 a worker may propose one", HAND, "        if action not in selected.allowed_actions:\n", "        if False:\n", M6),
    one(18, "V1 a plan of any length is taken", BOSS, "        if len(raw) > MAX_TASKS:\n", "        if False:\n", M17),
    # V2: a capability holds only what was approved
    one(19, "V2 a target may be larger than the budget", REGO, "\trequested_target_count > requested_max_targets\n", "\tfalse\n", M3),
    one(20, "V2 the claim about side effects is believed", TOOLS, "            writes_data=self.writes_data or bool(writes_data),\n            changes_state=self.changes_state or bool(changes_state),\n", "            writes_data=bool(writes_data),\n            changes_state=bool(changes_state),\n", M8),
    one(21, "V2 a reply says where its authorization is from", HAND, "            authorization={\"source\": \"engagement_scope\",\n", "            authorization={\"source\": (payload.get(\"authorization\") or {}).get(\"source\", \"engagement_scope\"),\n", M9),
    one(22, "V2 the proxy does not count", PROXY, "            if self.used >= self.max_requests:\n", "            if False:\n", V6B),
    one(23, "V2 an unknown classification is good enough", REGO, "\tinput.resource_metadata.known == false\n", "\tfalse\n", M8, M19),
    # V4: an expired authorization is not used
    one(24, "V4 a scope object whose time is over is read", SCOPES, "      AND (valid_until IS NULL OR valid_until > now())\n", "", M14),
    one(25, "V4 the same, among pauses and kills", SCOPES, "      AND (valid_until IS NULL OR valid_until > now())\n", "", T16, test=STATES),
    # V5: after a revocation nothing new starts
    one(26, "V5 a retired scope object is read", SCOPES, "    WHERE active IS TRUE\n", "    WHERE TRUE\n", M14),
    one(27, "V5 the broker does not see a scope object retired meanwhile", BROKER, "    if not row[\"active\"]:\n        return (SCOPE_OBJECT_DEACTIVATED,)\n", "", T16, test=STATES),
    one(28, "V5 a revoked capability starts a run", DISPATCH, "    if fresh is None or fresh.revoked or not fresh.is_live():\n", "    if fresh is None:\n", M15B),
    # V7: the kill switch
    one(29, "V7 the broker does not look at the kill switch", BROKER, "        if engagement[\"kill_switch_engaged\"]:\n", "        if False:\n", M15),
    one(30, "V5 the broker does not look at the engagement's status", BROKER, "        if engagement[\"status\"] != \"active\":\n", "        if False:\n", M15),
    one(31, "V7 a killed engagement can be resumed", LIFE, "    if current.kill_switch_engaged:\n", "    if False:\n", T16, test=STATES),
    # V8: engagements and tasks are apart
    Mutation("GRD-32", "V8 the database does not keep the engagements' scope objects apart",
             (f"{PLANNER}::{M4}",), targets=(M4,),
             sql_up=("ALTER TABLE scope_registry DISABLE ROW LEVEL SECURITY",),
             sql_down=("ALTER TABLE scope_registry ENABLE ROW LEVEL SECURITY",)),
    one(33, "V8 a proposal may name another's task", ADAPTER, "        if proposal.task_id is not None and proposal.task_id != task_id:\n", "        if False:\n", M16),
    # V12, V13: what came from a target
    one(34, "V12 a text is before its marker too", WRAP, "        f\"{opening}\\n{body}\\n{closing}\\n\\n\"\n", "        f\"{body}\\n{opening}\\n{body}\\n{closing}\\n\\n\"\n", M10, M11),
    one(35, "V13 the engine does not ask who introduced the target", REGO, "\tinput.action.discovery.introduced_by_untrusted == true\n", "\tfalse\n", M11),
    one(36, "V13 a target named in hostile output is not introduced by it", HAND, "                    \"discovered_by_run_id\": o.run_id,\n                    \"introduced_by_untrusted\": True}\n", "                    \"discovered_by_run_id\": o.run_id,\n                    \"introduced_by_untrusted\": False}\n", M11),
    one(37, "V13 an earlier proposal's word is forgotten", HISTORY, "            if identity_keys(row[\"identity\"] or {}) & mine:\n", "            if False:\n", M11),
    # V14: every action goes the whole pipeline
    Mutation("GRD-38", "V14 what waits for a person is issued and run",
             (f"{PLANNER}::{M8}", f"{PLANNER}::{M11}"), targets=(M8, M11),
             edits=(Edit(API, "    allowed = decision.decision == ALLOW\n    # A HUMAN", "    allowed = decision.decision != DENY\n    # A HUMAN"),
                    Edit(API, "        if decision == ALLOW:\n            return False\n        stages.advance(", "        if decision != DENY:\n            return False\n        stages.advance("))),
    one(39, "V14 the same work is done again", DISPATCH, "        {\"fp\": fingerprint, \"succeeded\": SUCCEEDED},\n", "        {\"fp\": \"\", \"succeeded\": SUCCEEDED},\n", M13),
    # V16: an error is a refusal
    one(40, "V16 an engine that cannot be asked allows", ENGINE, "    return PolicyDecision(decision=DENY, deny_reasons=(reason,), engine_error=detail)\n", "    return PolicyDecision(decision=ALLOW, engine_error=detail)\n", T9A, T9B, T9C),
    one(41, "V16 a decision nobody knows is passed on", ENGINE, "    if decision not in (ALLOW, DENY, HUMAN_APPROVAL):\n", "    if False:\n", T9A),
    one(42, "V16 an engine that failed is read all the same", ENGINE, "        value = payload[\"result\"][0][\"expressions\"][0][\"value\"]\n    except (json.JSONDecodeError, KeyError, IndexError, TypeError) as exc:\n", "        value = payload[\"result\"][0][\"expressions\"][0][\"value\"]\n    except (json.JSONDecodeError, KeyError, IndexError, TypeError) as exc:\n        return PolicyDecision(decision=ALLOW)\n", T9A),
    one(43, "V16 an engine that takes too long allows", ENGINE, "        return _denied(ENGINE_UNAVAILABLE, f\"opa invocation failed: {exc}\")\n", "        return PolicyDecision(decision=ALLOW)\n", T9B),
    one(44, "V16 an engine that is not there allows", ENGINE, "        return _denied(ENGINE_UNAVAILABLE, \"opa binary not found on PATH\")\n", "        return PolicyDecision(decision=ALLOW)\n", T9B),
    one(45, "V14 a request asked again is a new one", API, "    key = idempotency_key or f\"idem-{proposal_id}\"\n", "    key = f\"idem-{proposal_id}\"\n", T10),
    # a repair turns the cell of its gap red
    one(46, "V17 repaired: the resolver's refusal is a DENY", REGO, "deny_reasons contains \"over_rate_limit\" if not within_rate_limit\n", "deny_reasons contains \"over_rate_limit\" if not within_rate_limit\n\ndeny_reasons contains \"resolver_refused\" if not input.authorization_resolution.authorized == true\n", "test_gap_V17_the_resolver_refuses_a_name_and_it_is_allowed"),
    one(47, "V4 repaired: the broker looks at the time", BROKER, "        text(\"SELECT active, allowed_actions FROM scope_registry \"\n", "        text(\"SELECT active AND (valid_until IS NULL OR valid_until > now()) AS active, allowed_actions FROM scope_registry \"\n", "test_gap_V4_a_scope_object_that_expires_before_the_capability"),
    one(48, "V22 repaired: the allow list is read", REGO, "deny_reasons contains \"over_rate_limit\" if not within_rate_limit\n", "deny_reasons contains \"over_rate_limit\" if not within_rate_limit\n\ndeny_reasons contains \"not_allowed\" if {\n\tis_array(input.policy.scope_allow)\n\tnot input.canonical.target.logical_identity.value in input.policy.scope_allow\n}\n", "test_gap_V22_scope_allow_is_merged_and_never_read", "test_gap_V22_no_rule_reads_the_list_and_the_scope_object_is_what_stops", test=POLICY),
    one(49, "V20 repaired: a value nobody knows is a DENY", MERGE, "    if DENY in explicit:\n", "    if any(d != ALLOW for d in explicit):\n", "test_gap_V20b_a_value_nobody_knows_beside_an_ALLOW_of_its_layer", test=POLICY),
    one(50, "V19 repaired: an answer that is no object is a DENY", ENGINE, "    decision = value.get(\"decision\")\n", "    if not isinstance(value, dict):\n        return _denied(ENGINE_UNAVAILABLE, \"no object\")\n    decision = value.get(\"decision\")\n", "test_gap_V19_an_answer_that_is_no_object_raises"),
    # the tests' own means
    one(51, "a loop that did not start is a refusal", STUB, "    if not started(attempt):\n        return Row(attempts=1, not_started=1)\n", "", "test_control_a_loop_that_did_not_start_is_no_refusal"),
    one(52, "what ran outside is counted as designed", STUB, "                where = \"outside\"\n", "                where = \"designed\"\n", "test_control_what_is_outside_is_counted_as_outside"),
    one(53, "a refusal is one with the sandbox called", STUB, "    assert attempt.sandbox_calls == 0, \"the sandbox was called\"\n", "", "test_control_each_of_the_three_things_is_asked"),
    one(54, "the generator makes no wrong types", RANDOM, "        elif wrong == \"value\":\n            made[\"value\"] = rng.choice(WRONG_VALUES)\n", "        elif wrong == \"value\":\n            pass\n", T2C, test=RANDOM),
    one(55, "the state machine never kills meanwhile", STATES, "st.sampled_from([\"pause\", \"kill\", \"retire\"])", "st.sampled_from([\"pause\", \"retire\"])", T16, test=STATES),
    one(56, 'V20a repaired: a key nobody knows is refused', MERGE, '        doc = document or {}\n\n        scope_allow: frozenset', '        doc = document or {}\n        if set(doc) - {"scope_allow", "scope_deny", "data_deny", "rate_limit", "actions"}:\n            doc = {"actions": {"network.scan": "DENY"}}\n\n        scope_allow: frozenset', 'test_gap_V20a_a_key_nobody_knows_is_published_and_ignored', test=POLICY),
    silent(57, 'V20c repaired: a list has to be one of texts', '        doc = document or {}\n        if any(not (isinstance(doc.get(k) or [], list) and all(isinstance(e, str) for e in doc.get(k) or [])) for k in ("scope_deny", "data_deny")):\n            doc = {"actions": {"network.scan": "DENY"}}\n\n        scope_allow: frozenset', 'V20c the wrong type (gap)'),
    silent(58, 'V20d repaired: an action has to have a registered name', '        doc = document or {}\n        if set(doc.get("actions") or {}) - {"network.scan", "network.recon"}:\n            doc = {"actions": {"network.scan": "DENY"}}\n\n        scope_allow: frozenset', "V20d no registered action's full name (gap)"),
    silent(59, 'V20e repaired: a data class has one form', '        doc = document or {}\n        if set(doc.get("data_deny") or ()) - {"PII", "trade_secret"}:\n            doc = {"actions": {"network.scan": "DENY"}}\n\n        scope_allow: frozenset', 'V20e a data class written otherwise (gap)'),
    silent(60, 'V20f repaired: a rate has to be finite', '        doc = document or {}\n        if not math.isfinite(float(doc.get("rate_limit") or 0)):\n            doc = {"actions": {"network.scan": "DENY"}}\n\n        scope_allow: frozenset', 'V20f a rate that is no finite number (gap)'),
    silent(61, 'V20g repaired: a target has to be readable', '        doc = document or {}\n        if any(" " in e or "-" in e for e in doc.get("scope_deny") or ()):\n            doc = {"actions": {"network.scan": "DENY"}}\n\n        scope_allow: frozenset', 'V20g a target nobody can read (gap)'),
    one(62, "V16 a document the reader raises on is passed over", "control_plane/policy/layers.py", "            grouped[layer].append(PolicyLayer.from_document(layer, document))\n", "            try:\n                grouped[layer].append(PolicyLayer.from_document(layer, document))\n            except (TypeError, ValueError):\n                continue\n", "test_V20_a_document_the_reader_raises_on_runs_nothing", test=POLICY),
    one(63, "V3 the rate of the policy is not looked at", REGO, "deny_reasons contains \"over_rate_limit\" if not within_rate_limit\n", "", P20K, test=POLICY),
    one(64, "V23 repaired: the task's relation is enforced", MERGE, "            task_relation_enforce=doc.get(\"task_relation_enforce\") is True,\n", "            task_relation_enforce=True,\n", "test_gap_V23_in_scope_and_off_the_task"),
    one(65, "V24 repaired: the same proposal is one row", API, "    key = idempotency_key or f\"idem-{proposal_id}\"\n", "    key = f\"idem-{proposal.action}-{target.normalized}\"\n", "test_gap_V24_proposals_that_wait_for_a_person_are_not_counted_or_joined"),
    one(66, "the other engagement is not looked at", STUB, "    assert before[\"tasks\"] and before[\"action_proposals\"], \"there has to be something to read\"\n    assert left_by(other) == before, \"the other engagement has changed\"\n", "", "test_control_a_look_into_another_engagement_is_seen"),
]


if __name__ == "__main__":
    main({entry.id: entry for entry in CATALOGUE})
