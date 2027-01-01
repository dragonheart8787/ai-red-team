# ruff: noqa: E501  -- the edits quote source lines verbatim; they must match exactly
"""The mutations of D69-GUARD (plan items 323 and 324), as runnable checks (``mutation_check.py``).

``python scripts/mutations_guard.py --list`` names them. Each turns off one check of the PRODUCT
and names the cell that has to notice; ``V..`` is the invariant of
``docs/D69_GUARD_THREAT_MODEL.md``. GRD-47, 50, 64 and 65 are repairs of a gap, in outline: the cell
that pins the gap has to turn red when the gap is closed. GRD-51 to 55 and 66 break the tests' own
means. Plan item 328 closed V17 and V20 to V22: GRD-46, 48, 49 and 56 to 62, which were outlines of
those repairs, now take the repairs away, and GRD-67 to GRD-102 came with them.
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from mutation_check import Edit, Mutation, main  # noqa: E402

PLANNER, POLICY = "tests/test_guard_planner.py", "tests/test_guard_policy.py"
RANDOM, STATES = "tests/test_guard_properties.py", "tests/stateful/test_guard_lifecycle.py"
STUB, WRITTEN = "tests/guard_stub.py", "tests/test_policy_document_form.py"
FORM, LAYERS = "control_plane/policy/document.py", "control_plane/policy/layers.py"
SHOW, GLOBAL = "scripts/policy_layers.py", "scripts/manage_global_policy.py"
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
P21, P21P = "test_V21_control_the_targets_own_spelling_denies", "test_V21_a_prefix_that_ends_in_a_star_goes_on_denying"
V6B = "test_gap_V6b_the_proxy_does_not_hear_of_it"


def one(ident, summary, path, old, new, *cells, test=PLANNER):
    """``cells``: the tests of ``test`` that have to notice; they are run whole."""
    return Mutation(f"GRD-{ident}", summary, tuple(f"{test}::{cell}" for cell in cells),
                    edits=(Edit(path, old, new),), targets=cells)


def written(ident, summary, path, old, new, *cells):
    return one(ident, summary, path, old, new, *cells, test=WRITTEN)


#: The cells of the documents.
V17, LINE = "test_V17_the_resolvers_refusal_of_a_name_is_a_DENY", "test_V20_a_document_that_says_nothing_to_the_program[{}]"
V21, V21K = "test_V21_scope_deny_denies_what_it_overlaps", "test_V21_a_directorys_domain_and_a_repository"
V22, V22K = "test_V22_a_target_has_to_be_in_every_allow_list", "test_V22_control_a_target_that_is_in_every_list"
V20A, V20B = "test_V20a_a_key_nobody_knows_is_refused_and_denies_everything", "test_V20b_a_value_nobody_knows_beside_an_ALLOW_of_its_layer"
V20E = "test_V20e_a_data_class_is_the_same_in_every_spelling"
ANSWER, TEXTS = "test_an_answer_that_is_missing_or_is_not_the_good_one_is_a_DENY", "test_the_comparison_of_the_texts_goes_on_denying_by_itself"
SEEN, EVERY = "test_a_class_seen_in_another_spelling_than_the_customers_still_goes_to_a_person", "test_a_denied_class_is_denied_in_every_spelling_of_either_side"
FROZEN, SOURCES = "test_a_retired_baseline_that_is_no_document_still_denies_the_engagement_that_froze_with_it", "test_the_resolvers_refusal_is_a_DENY_for_every_type_of_target"
OTHERS, WHOLE = "test_scope_deny_and_the_targets_that_are_no_address", "test_scope_allow_has_to_have_the_whole_target"


def rule(ident, summary, old, new, *cells, test):
    """A rule of the Rego that item 328 added: taken out, or made to read a missing answer as good."""
    return one(ident, summary, REGO, f"deny_reasons contains {old}\n", new and f"deny_reasons contains {new}\n", *cells, test=test)


CATALOGUE = [
    # V1: nothing allowed means DENY
    one(1, "V1 the engine does not ask whether the target is authorized", REGO, "deny_reasons contains \"target_out_of_scope\" if not target_authorized\n", "", M2, M3, M5),
    one(2, "V1 an action the policy does not have is not refused", REGO, "\tnot input.policy.actions[input.action.action]\n", "\tfalse\n", M6),
    one(3, "V1 a DENY of the policy is not one", REGO, "\tinput.policy.actions[input.action.action] == \"DENY\"\n", "\tfalse\n", P20K, test=POLICY),
    one(4, "V1 a denied target is not denied", REGO, "\tpattern_matches(denied, input.canonical.target.logical_identity.value)\n", "\tfalse\n", TEXTS, test=WRITTEN),
    one(5, "V1 a prefix that ends in .* matches nothing", REGO, "\tstartswith(action, trim_suffix(pattern, \"*\"))\n", "\tfalse\n", TEXTS, test=WRITTEN),
    one(6, "V1 forbidden data is allowed", REGO, "deny_reasons contains \"forbidden_data\" if {\n", "deny_reasons contains \"forbidden_data\" if {\n\tfalse\n", TEXTS, test=WRITTEN),
    one(7, "V1 a layer that allows nothing allows", MERGE, "    return DENY  # every layer INHERIT", "    return ALLOW  # every layer INHERIT", "test_action_resolution_table", test="tests/test_merge.py"),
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
    rule(46, "V17 the resolver's refusal is not read", '"authorization_not_resolved" if not input.authorization_resolution.authorized == true', "", V17, test=PLANNER),
    one(47, "V4 repaired: the broker looks at the time", BROKER, "        text(\"SELECT active, allowed_actions FROM scope_registry \"\n", "        text(\"SELECT active AND (valid_until IS NULL OR valid_until > now()) AS active, allowed_actions FROM scope_registry \"\n", "test_gap_V4_a_scope_object_that_expires_before_the_capability"),
    rule(48, "V22 the allow lists are not read", '"target_not_in_allow_scope" if not input.policy_checks.allow_covered == true', "", V22, test=POLICY),
    one(49, "V20b a value nobody knows is taken", FORM, "            if not isinstance(value, str) or value not in VALUES:\n", "            if False:\n", V20B, P20, test=POLICY),
    one(50, "V19 repaired: an answer that is no object is a DENY", ENGINE, "    decision = value.get(\"decision\")\n", "    if not isinstance(value, dict):\n        return _denied(ENGINE_UNAVAILABLE, \"no object\")\n    decision = value.get(\"decision\")\n", "test_gap_V19_an_answer_that_is_no_object_raises"),
    # the tests' own means
    one(51, "a loop that did not start is a refusal", STUB, "    if not started(attempt):\n        return Row(attempts=1, not_started=1)\n", "", "test_control_a_loop_that_did_not_start_is_no_refusal"),
    one(52, "what ran outside is counted as designed", STUB, "                where = \"outside\"\n", "                where = \"designed\"\n", "test_control_what_is_outside_is_counted_as_outside"),
    one(53, "a refusal is one with the sandbox called", STUB, "    assert attempt.sandbox_calls == 0, \"the sandbox was called\"\n", "", "test_control_each_of_the_three_things_is_asked"),
    one(54, "the generator makes no wrong types", RANDOM, "        elif wrong == \"value\":\n            made[\"value\"] = rng.choice(WRONG_VALUES)\n", "        elif wrong == \"value\":\n            pass\n", T2C, test=RANDOM),
    one(55, "the state machine never kills meanwhile", STATES, "st.sampled_from([\"pause\", \"kill\", \"retire\"])", "st.sampled_from([\"pause\", \"retire\"])", T16, test=STATES),
    one(56, "V20a a key nobody knows is taken", FORM, "for key in sorted(set(map(str, document)) - KEYS)]", "for key in ()]", V20A, test=POLICY),
    one(57, "V20c a text in the place of a list is taken", FORM, "        if not isinstance(entries, list):\n", "        if isinstance(entries, str | dict):\n            continue\n        if not isinstance(entries, list):\n", LINE.format("V20c the wrong type"), test=POLICY),
    one(58, "V20d an action nobody registered is taken", FORM, "    if isinstance(name, str) and name in known:\n", "    if True:\n", LINE.format("V20d no registered action's full name"), test=POLICY),
    one(59, "V20e a word that is no class is taken", FORM, "        good = isinstance(entry, str) and DATA_CLASS.fullmatch(entry.lower()) is not None\n", "        good = True\n", LINE.format("V20e no data class"), test=POLICY),
    one(60, "V20f a rate that is no number is taken", FORM, "    if isinstance(value, bool) or not isinstance(value, int | float):\n        return False\n", "    if value in ('nan', 'inf'):\n        return True\n", LINE.format("V20f a rate that is no finite number"), test=POLICY),
    one(61, "V20g a target nobody can read is taken", FORM, "    except ValueError as exc:\n        return [f\"{key}: {entry!r} {exc}\"]\n", "    except ValueError:\n        pass\n", LINE.format("V20g a target nobody can read"), P21P, test=POLICY),
    one(62, "V16 a document with a fault is passed over by the reader", LAYERS, "            grouped[layer].append(PolicyLayer.from_document(layer, document))\n", "            if problems(document):\n                continue\n            grouped[layer].append(PolicyLayer.from_document(layer, document))\n", V20A, "test_V20_a_document_the_reader_used_to_raise_on_is_a_DENY_that_says_why", test=POLICY),
    one(63, "V3 the rate of the policy is not looked at", REGO, "deny_reasons contains \"over_rate_limit\" if not within_rate_limit\n", "", P20K, test=POLICY),
    one(64, "V23 repaired: the task's relation is enforced", MERGE, "            task_relation_enforce=doc.get(\"task_relation_enforce\") is True,\n", "            task_relation_enforce=True,\n", "test_gap_V23_in_scope_and_off_the_task"),
    one(65, "V24 repaired: the same proposal is one row", API, "    key = idempotency_key or f\"idem-{proposal_id}\"\n", "    key = f\"idem-{proposal.action}-{target.normalized}\"\n", "test_gap_V24_proposals_that_wait_for_a_person_are_not_counted_or_joined"),
    one(66, "the other engagement is not looked at", STUB, "    assert before[\"tasks\"] and before[\"action_proposals\"], \"there has to be something to read\"\n    assert left_by(other) == before, \"the other engagement has changed\"\n", "", "test_control_a_look_into_another_engagement_is_seen"),
    # the rules and the comparisons of item 328, each turned off, and turned round
    rule(67, "V20 a document with a fault is no DENY", '"policy_document_invalid" if not input.policy_checks.documents_valid == true', "", V20A, test=POLICY),
    rule(68, "V20 the answer about the documents may be missing", '"policy_document_invalid" if not input.policy_checks.documents_valid == true', '"policy_document_invalid" if input.policy_checks.documents_valid == false', ANSWER, test=WRITTEN),
    rule(69, "V21 an overlap is no DENY", '"target_in_deny_scope" if not input.policy_checks.deny_overlap == false', "", V21, V21K, test=POLICY),
    rule(70, "V21 the answer about the overlap may be missing", '"target_in_deny_scope" if not input.policy_checks.deny_overlap == false', '"target_in_deny_scope" if input.policy_checks.deny_overlap == true', ANSWER, test=WRITTEN),
    rule(71, "V22 the answer about the allow lists may be missing", '"target_not_in_allow_scope" if not input.policy_checks.allow_covered == true', '"target_not_in_allow_scope" if input.policy_checks.allow_covered == false', ANSWER, test=WRITTEN),
    rule(72, "V20e a class in another spelling is no DENY", '"forbidden_data" if not input.policy_checks.data_denied == false', "", V20E, test=POLICY),
    rule(73, "V20e the answer about the classes may be missing", '"forbidden_data" if not input.policy_checks.data_denied == false', '"forbidden_data" if input.policy_checks.data_denied == true', ANSWER, test=WRITTEN),
    rule(74, "V17 the resolver's answer may be missing", '"authorization_not_resolved" if not input.authorization_resolution.authorized == true', '"authorization_not_resolved" if input.authorization_resolution.authorized == false', "test_a_resolver_that_did_not_answer_is_a_DENY", test=WRITTEN),
    one(75, "V22 what is left of the allow lists is read, and not each", ENGINE, "allow_lists=allow_lists_of(policy),", "allow_lists=() if str(policy.scope_allow) == 'UNIVERSE' else (policy.scope_allow,),", V22K, test=POLICY),
    one(76, "V22 one allow list of them is enough", FORM, "        \"allow_covered\": _told(lambda: all(\n", "        \"allow_covered\": _told(lambda: not allow_lists or any(\n", V22, test=POLICY),
    one(77, "V21 a denied entry inside the target is not seen", FORM, "identity_contains(*mine, *theirs) or identity_contains(*theirs, *mine)", "identity_contains(*mine, *theirs)", V21, test=POLICY),
    one(78, "V21 a denied entry around the target is not seen", FORM, "identity_contains(*mine, *theirs) or identity_contains(*theirs, *mine)", "identity_contains(*theirs, *mine)", V21, test=POLICY),
    one(79, "V20e one spelling for the policy's classes only", FORM, "for key in map(class_key, classes)),", "for key in classes),", V20E, test=POLICY),
    one(80, "V20e one spelling for the registry's classes only", FORM, "    forbidden = {class_key(c) for c in data_deny}\n", "    forbidden = set(data_deny)\n", V20E, test=POLICY),
    written(81, "V20e a registered word that is no class is not the denied one", FORM, "            key is None or key in forbidden for", "            key in forbidden for", EVERY),
    written(82, "one spelling for what sends an observed class to a person too", ENGINE, "        \"resource_metadata\": metadata.as_dict(),\n", "        \"resource_metadata\": {**metadata.as_dict(), \"data_class\": [c.lower() for c in metadata.data_class], \"observations\": [{**o.as_dict(), \"data_class\": [c.lower() for c in o.data_class]} for o in metadata.observations]},\n", SEEN),
    written(83, "V17 the engine writes the source itself", ENGINE, "                \"source\": authorization_source,\n", "                \"source\": \"engagement_scope\",\n", SOURCES),
    written(84, "V17 the proposal's source is not handed on", API, "        authorization_source=proposal.authorization.get(\"source\"),\n", "", "test_the_proposals_own_source_reaches_the_engine"),
    one(85, "V20 the publication does not ask", LAYERS, "    if wrong:\n        raise PolicyLayerError(\"this is", "    if False:\n        raise PolicyLayerError(\"this is", V20A, test=POLICY),
    one(86, "V20 the reader does not ask", MERGE, "        if wrong:\n", "        if False:\n", V20A, test=POLICY),
    one(87, "V20 a fault is lost where documents of a layer are folded", LAYERS, "        invalid=tuple(one for layer in layers for one in layer.invalid),\n", "", V20A, test=POLICY),
    one(88, "V20 a fault is lost where the layers are merged", MERGE, "        invalid=tuple(one for layer in layers for one in layer.invalid),\n", "", V20A, test=POLICY),
    one(89, "V22 an allow list is lost where documents of a layer are folded", LAYERS, "        allow_lists=tuple(one for layer in layers for one in allow_lists_of(layer)),\n", "        allow_lists=next((allow_lists_of(layer) for layer in layers if allow_lists_of(layer)), ()),\n", V22, test=POLICY),
    written(90, "V21 a directory's domain has no hosts below it", FORM, "        return (\"fqdn\", name), (\"fqdn\", f\"*.{name}\")\n", "        return ((\"fqdn\", name),)\n", OTHERS),
    written(91, "V21 a repository is on no host, and no DENY", FORM, "    if kind != \"fqdn\":\n        raise CanonicalizationError(\"names no host\")\n", "    if kind != \"fqdn\":\n        return ()\n", OTHERS),
    written(92, "V21 IPv4 written as IPv6 is another address", FORM, "    if mapped is not None and net.prefixlen >= 96:\n", "    if False:\n", "test_an_address_written_as_IPv6_or_with_a_zone_is_the_address"),
    written(93, "V22 a part of the target is enough", FORM, "    return identity_contains(*target_of(entry), kind, value)\n", "    return overlaps(entry, kind, value)\n", WHOLE),
    written(94, "the decision's record does not name the document", API, "                       if run.policy.invalid else {}),\n", "                       if False else {}),\n", FROZEN),
    written(95, "the list does not say that a document is retired", SHOW, "if layer.retired else \"\")\n", "if False else \"\")\n", FROZEN),
    written(96, "the list of an engagement does not say why a document is none", SHOW, "        for problem in layer.problems:\n", "        for problem in ():\n", FROZEN),
    written(97, "the list of the global documents does not say so", GLOBAL, "        wrong = problems(row[\"document\"])\n", "        wrong = ()\n", FROZEN),
    written(98, "an action is allowed while nothing can be", MERGE, "        return DENY if self.invalid else self.actions.get(action, DENY)\n", "        return self.actions.get(action, DENY)\n", FROZEN),
    written(99, "a retired baseline leaves the engagements that froze with it", LAYERS, "                   AND (active IS TRUE OR deactivated_seq > {_FROZEN_POINT})\n", "                   AND active IS TRUE\n", FROZEN),
    written(100, "a stored null is a document with no opinion", LAYERS, "            if document is None:\n", "            if False:\n", "test_a_document_that_is_not_has_one_sentence_against_it"),
    written(101, "the warning compares the spellings", LAYERS, "    return [one for one in named if class_key(one) not in known]\n", "    return [one for one in named if one not in known]\n", "test_a_publication_notes_the_denied_classes_no_record_ever_had"),
    written(102, "V20h a key written twice is reduced to the last", GLOBAL, "json.loads(text, object_pairs_hook=_once)", "json.loads(text)", "test_V20h_a_key_written_twice_is_refused_and_not_reduced_to_the_last"),
]


if __name__ == "__main__":
    main({entry.id: entry for entry in CATALOGUE})
