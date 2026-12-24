# ruff: noqa: E501  -- the edits quote source lines verbatim; they must match exactly
"""The mutations of D69-DISCLOSE (plan items 287-288), as runnable checks (``mutation_check.py``).

``python scripts/mutations_disclose.py --list`` names them. The table they are held against is the
pre-registered block of ``tests/test_d69_disclose.py``.
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from mutation_check import Edit, Mutation, main  # noqa: E402

TABLE = "tests/test_d69_disclose.py"
WORKER = "agents/llm/worker_base.py"
SUPERVISOR = "agents/llm/supervisor_base.py"
ALLOWLIST = "harness/action_allowlist.py"
ADAPTER = "harness/loop_adapter.py"
SOURCE = "harness/task_source.py"
STEP = "harness/worker_step.py"
HARNESS = "scripts/run_harness.py"
SHADOW = "scripts/run_shadow.py"
READING = "scripts/shadow_lab/shadow6_reading.py"

D1 = "test_D1_off_the_digests_are_what_they_were"
D3 = "test_D3_off_every_byte_a_role_is_sent_is_what_it_was"
D4 = "test_D4_off_a_refusal_is_not_shown"
D5 = "test_D5_on_and_nothing_refused_there_is_no_field"
T1 = "test_T1_the_texts_and_the_one_definition"
T2 = "test_T2_a_text_is_shown_with_the_actions_it_is_about"
T4 = "test_T4_a_candidate_shows_the_types_the_check_has"
T5 = "test_T5_every_reason_to_refuse_is_shown_or_exempt"
E1 = "test_E1_what_the_text_allows_of_the_fifth_shadows_scope_is_accepted"
E4 = "test_E4_the_pattern_shown_is_the_check"
E5 = "test_E5_a_port_and_a_length_are_accepted_as_shown"
R1 = "test_R1_a_reply_refused_whole_has_its_code"
R2 = "test_R2_a_workers_refused_reply_is_kept_too"
R3 = "test_R3_every_check_keeps_the_action_and_the_type"
R4 = "test_R4_no_word_of_a_models_gets_into_the_field"
R5 = "test_R5_a_role_that_raises_the_refusal_itself"
F1 = "test_F1_a_refusal_is_shown_once_with_its_count"
F2 = "test_F2_a_call_that_gave_no_plan_takes_nothing_away"
F3 = "test_F3_each_engagement_has_its_own"
F5 = "test_F5_the_ledgers_switch_does_not_matter"
F6 = "test_F6_a_proposal_that_was_not_made_is_shown"
L1 = "test_L1_the_four_plans_without_or_with_too_few_tasks_are_told_apart"
K1 = "test_K1_the_kinds_of_a_plan"
K2 = "test_K2_the_earlier_records_are_read_and_nothing_is_made_up"
K3 = "test_K3_R16_what_came_after_a_refusal"
K4 = "test_K4_a_plan_line_that_is_not_the_records_is_a_defect"
K5 = "test_K5_R10_counts_the_checks_refusals_only"
K6 = "test_K6_the_programs_commands_use_them"

TOLD = "        if outcome.failure is None:\n            self._told[engagement_id] = began\n"
KEPT = "            self.engagement_id, side, _one_of(action, (*ALLOWED_ACTIONS, *OPTIONAL_ACTIONS)),\n            _one_of(target_type, TARGET_TYPES), reason))\n"
COUNTED = "            if r.engagement_id == engagement_id)\n"


def one(id_: str, summary: str, run: tuple[str, ...], path: str, old: str, new: str,
        targets: tuple[str, ...] | None = None, also: tuple[Edit, ...] = ()) -> Mutation:
    return Mutation(f"DISCLOSE-{id_}", summary, tuple(f"{TABLE}::{name}" for name in run),
                    edits=(Edit(path, old, new), *also), targets=targets or run)


CATALOGUE = [
    one("M1", "a candidate does not show its target types", (T4, E1), WORKER,
        "        if self.target_types:\n", "        if False:\n"),
    one("M2", "the types shown are not the ones checked: the check has a list of its own", (T1, E1), ALLOWLIST,
        "OPTIONAL_TARGET_TYPES: Mapping[str, tuple[str, ...]] = ACTION_TARGET_TYPES\n",
        "OPTIONAL_TARGET_TYPES: Mapping[str, tuple[str, ...]] = dict(ACTION_TARGET_TYPES)\n",
        targets=(T1, E1),
        also=(Edit(ALLOWLIST, "    return action not in OPTIONAL_TARGET_TYPES or type_ in OPTIONAL_TARGET_TYPES[action]\n",
                   "    return action not in OPTIONAL_TARGET_TYPES or type_ in (*OPTIONAL_TARGET_TYPES[action], \"url\")\n"),)),
    one("M3", "the feedback carries the target's value where its type is", (R3, R4), ALLOWLIST,
        "    return identity.get(\"type\") if isinstance(identity, Mapping) else None\n",
        "    return identity.get(\"value\") if isinstance(identity, Mapping) else None\n",
        also=(Edit(ALLOWLIST, "            _one_of(target_type, TARGET_TYPES), reason))\n",
                   "            str(target_type), reason))\n"),)),
    one("M4", "a failed plan takes the feedback away", (F2,), ADAPTER, TOLD,
        "        self._told[engagement_id] = began\n",
        targets=(F2 + "[failed]", F2 + "[refused whole]")),
    one("M5", "a refusal line has the round before", (L1,), HARNESS,
        "refusal.reason, self.round, refusal.action,", "refusal.reason, self.round - 1, refusal.action,"),
    one("M6", "a plan whose every task was refused is read as empty", (K1, L1), READING,
        "    if not line[\"accepted\"]:\n        return ALL_REFUSED\n",
        "    if not line[\"accepted\"]:\n        return EMPTY\n"),
    one("M7", "a new code of the Worker's is not disclosed", (T5,), WORKER,
        "    \"ports_malformed\", \"port_not_offered\", \"path_not_accepted\",\n",
        "    \"ports_malformed\", \"port_not_offered\", \"path_not_accepted\", \"a_new_reason\",\n"),
    one("M8", "a new code of the harness's checks is not disclosed", (T5,), ALLOWLIST,
        "REASON_CODES = (*REASON_CODES, REASON_SOURCE_NOT_FOUND)\n",
        "REASON_CODES = (*REASON_CODES, REASON_SOURCE_NOT_FOUND, \"a_new_reason\")\n"),
    one("M9", "a new code of the Supervisor's is not disclosed", (T5,), SUPERVISOR,
        "    \"target_value_empty\", \"goal_empty\", \"priority_not_an_integer\", \"priority_out_of_range\",\n",
        "    \"target_value_empty\", \"goal_empty\", \"priority_not_an_integer\", \"priority_out_of_range\",\n    \"a_new_reason\",\n"),
    one("M10", "what was shown is shown and counted again", (F1,), ADAPTER, TOLD, ""),
    one("M11", "the feedback is shown with no optional action on", (D4,), ADAPTER,
        "        if self._optional.names:                        # D69-DISCLOSE, plan item 287\n",
        "        if True:\n"),
    one("M12", "the feedback follows the ledger's switch", (F5,), ADAPTER,
        "        if self._optional.names:                        # D69-DISCLOSE, plan item 287\n",
        "        if self._optional.names and self._task_ledger:\n", targets=(F5 + "[False]",)),
    one("M13", "the field is there when nothing was refused", (D3, D5), SUPERVISOR,
        "        if state.refusals:                              # D69-DISCLOSE, plan item 287\n",
        "        if True:\n"),
    one("M14", "the Worker's rules are said with no optional action on", (D1, D3, T2), WORKER,
        "    if set(actions) & set(ACTION_TARGET_TYPES):         # D69-DISCLOSE, plan item 287\n",
        "    if True:\n", targets=(D1, D3, T2 + "[none]")),
    one("M15", "the pattern shown allows what the check refuses", (E4,), WORKER,
        "WEB_PATH_PATTERN = f\"^/({_SEGMENT}(/{_SEGMENT})*/?)?$\"\n",
        "WEB_PATH_PATTERN = \"^/[A-Za-z0-9._~/-]*$\"\n"),
    one("M16", "the action a model wrote is kept as it is", (R2, R4), ALLOWLIST, KEPT,
        "            self.engagement_id, side, str(action),\n            _one_of(target_type, TARGET_TYPES), reason))\n",
        targets=(R2 + "[action_not_in_scope_object]", R4)),
    one("M17", "the target type a model wrote is kept as it is", (R1, R4), ALLOWLIST, KEPT,
        "            self.engagement_id, side, _one_of(action, (*ALLOWED_ACTIONS, *OPTIONAL_ACTIONS)),\n            str(target_type), reason))\n",
        targets=(R1 + "[target_type_unknown]", R4)),
    one("M18", "the action is not kept: always \"other\"", (R3, F1), ALLOWLIST, KEPT,
        "            self.engagement_id, side, REFUSAL_OTHER,\n            _one_of(target_type, TARGET_TYPES), reason))\n"),
    one("M19", "a whole reply that was refused is not kept", (R1, F2), ADAPTER,
        "        self._note_refused_replies(self._supervisor, before, SIDE_PLAN)\n", "",
        targets=(R1, F2 + "[refused whole]")),
    one("M20", "a Worker's reply that was refused is not kept", (R2, F6), ADAPTER,
        "            self._note_refused_replies(self._worker, before, SIDE_PROPOSAL)     # plan item 287\n", "",
        targets=(R2, F6 + "[the Worker's rule]")),
    one("M21", "a refusal a role raises itself is not kept", (R5,), SOURCE,
        "        counter.record_reply(side=SIDE_PLAN, reason=exc.code, action=action,\n                             target_type=target_type)\n", ""),
    one("M22", "a code outside the closed set is kept", (R5,), SUPERVISOR,
        "        self.code = code if code in SUPERVISOR_REFUSAL_CODES else REFUSAL_OTHER\n",
        "        self.code = code\n", targets=(R5 + "[raised1-other]",),
        also=(Edit(ALLOWLIST, "        self._keep(side, _one_of(reason, REPLY_CODES[side]), action, target_type)\n",
                   "        self._keep(side, reason, action, target_type)\n"),)),
    one("M23", "one engagement is shown another's refusals", (F3,), ADAPTER, COUNTED,
        "            if True)\n"),
    one("M24", "a refused reply is counted as one of the checks'", (R1, R2), ALLOWLIST,
        "        self._keep(side, _one_of(reason, REPLY_CODES[side]), action, target_type)\n",
        "        self._entries.append((side, str(reason)))\n        self._keep(side, _one_of(reason, REPLY_CODES[side]), action, target_type)\n"),
    one("M25", "a task's checks are not told what they are asked of", (F1, L1), SOURCE,
        "        counter.about(task.action, task.target)         # plan item 287\n", ""),
    one("M26", "a proposal's checks are not told what they are asked of", (R3, F6), STEP,
        "    refusals.about(result.action, getattr(result.proposal, \"target\", None))     # plan item 287\n", "",
        targets=(R3,)),
    one("M27", "the plan line does not say why a reply was refused whole", (L1,), SHADOW,
        "                     \"refusal_code\": _identifier(result.refusal_code),\n",
        "                     \"refusal_code\": None,\n"),
    one("M28", "the plan line has the tasks created for the tasks returned", (L1,), SHADOW,
        "                     \"returned\": result.returned, \"accepted\": len(result.created),\n",
        "                     \"returned\": len(result.created), \"accepted\": len(result.created),\n"),
    one("M29", "an older record's plan is read as empty", (K1, K2), READING,
        "    if line.get(\"returned\") is None:\n        return GONE\n",
        "    if line.get(\"returned\") is None:\n        return EMPTY\n"),
    one("M30", "R16 calls any refusal of the same reason the same", (K3,), READING,
        "            again = [kind for kind in now if kind in told]\n",
        "            again = [kind for kind in now if kind[3] in {k[3] for k in told}]\n"),
    one("M31", "the plan line's numbers are not held against the refusal lines", (K4, K6), READING,
        "            if line[\"refused\"] != refused[line[\"round\"]]:\n", "            if False:\n",
        targets=(K4 + "[lines-words3]", K6)),
    one("M32", "R10 counts a refused reply among the checks' refusals", (K5,), READING,
        "    return line[\"side\"] == \"plan\" or line[\"reason\"] not in REASON_CODES\n", "    return False\n"),
    one("M33", "the source's condition is not said to the Supervisor", (T2, T5), SUPERVISOR,
        "            named[\"action\"][\"description\"] += \" \" + SOURCE_RULE\n", "            pass\n",
        targets=(T2 + "[web.get+http.fingerprint]", T5)),
    one("M34", "that the action has to be the scope object's is not said to the Worker", (T2, T5), WORKER,
        "        for name, rule in ((\"action\", ACTION_RULE), (\"target_type\", TARGET_TYPES_RULE),\n",
        "        for name, rule in ((\"action\", \"\"), (\"target_type\", TARGET_TYPES_RULE),\n",
        targets=(T2 + "[dns.resolve]", T5)),
    one("M35", "the longest path shown is one more than accepted", (E5,), WORKER,
        "            \"maxLength\": WEB_PATH_MAX_CHARS,\n", "            \"maxLength\": WEB_PATH_MAX_CHARS + 1,\n"),
]


if __name__ == "__main__":
    main({entry.id: entry for entry in CATALOGUE})
