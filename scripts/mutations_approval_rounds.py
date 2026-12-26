# ruff: noqa: E501  -- the edits quote source lines verbatim; they must match exactly
"""The mutations of what an approval came to in the ledger, and of an observation in two parts
(D69-APPROVE, plan items 305, 306), as runnable checks (``mutation_check.py``).

``python scripts/mutations_approval_rounds.py --list`` names them. The table they are held against
is the pre-registered block of ``tests/test_approval_rounds.py``.
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from mutation_check import Edit, Mutation, main  # noqa: E402

TABLE = "tests/test_approval_rounds.py"
LEDGER, ADAPTER = "harness/task_ledger.py", "harness/loop_adapter.py"
BASE, SHADOW = "agents/llm/supervisor_base.py", "scripts/run_shadow.py"
REGISTRATION = "control_plane/api/approval_registration.py"
READING = "scripts/shadow_lab/engagement_reading.py"
CHECK = "scripts/shadow_lab/check_registration.py"

K1, K2, K3 = "test_K1_the_switch_off", "test_K2_each_state", "test_K3_the_text_is_in_the_header_and_in_no_digest"
K4, K5 = "test_K4_every_value_has_its_text", "test_K5_a_text_says_what_is_and_gives_no_advice"
K6, K7 = "test_K6_the_copied_codes_are_the_ones_they_are_copied_from", "test_K7_the_adapter_asks_for_what_it_is_told"
K8, K8W = "test_K8_the_registrations_switch", "test_K8_the_switch_without_the_ledger_is_not_registered"
K9, K10 = "test_K9_what_was_not_a_persons_to_decide_is_as_it_was", "test_K10_the_last_decided_proposal_of_a_task_counts"
K11 = "test_K11_after_a_whole_step"
L1, L2 = "test_L1_what_does_not_hold_together", "test_L2_the_engagement_is_the_first_parts"
L3, L4 = "test_L3_the_step_has_to_be_over", "test_L4_a_second_part_through_the_runner"
L6 = "test_L6_a_record_that_nothing_was_approved_is_enough"
M1, M2 = "test_M1_the_same_values", "test_M2_one_value_that_is_not_the_same"
M2O = "test_M2_an_engagement_that_is_no_observations_and_a_file_that_is_not_registered"
M4 = "test_M4_the_step_refuses"
R1, R2 = "test_R1_whose_rows_are_whose", "test_R2_rows_that_went_away_are_refused"
R3, R4 = "test_R3_what_is_not_a_first_part_and_its_second", "test_R4_one_observation_two_parts_and_the_step_apart"
R5, R6 = "test_R5_both_parts_rows_and_the_steps_record_are_asked_for", "test_R6_the_check_after_a_second_part"
S1, S2 = "test_S1_a_switch_that_is_not_a_bool", "test_S2_each_is_named"
S3 = "test_S3_through_the_two_programs"
C1, C2 = "test_C1_an_owners_step", "test_C2_what_is_pasted"
C3, C4 = "test_C3_the_owner_decides_and_signs", "test_C4_an_owners_step_that_fails"
C4N = "test_C4_an_owners_step_and_no_approvals_registered"
C5 = "test_C5_the_roles_of_a_check_with_approvals"


def cells(targets):
    return tuple(f"{TABLE}::{name}" for name in targets)


def one(ident, summary, targets, old, new, *, path=LEDGER, **extra):
    return Mutation(ident, summary, cells(targets), edits=(Edit(path, old, new),), targets=targets,
                    **extra)


ASKED = """    problems = switch_problems(reg)                 # plan item 305: before anything asks one
    if problems:
        return problems
"""


def moved(ident, summary, after):
    """The switches are asked for their type only after the line ``after``."""
    later = ASKED if after.lstrip().startswith("return") else ASKED.replace(
        "problems = switch", "problems += switch").split("    if")[0]
    return Mutation(ident, summary, cells((S1,)), targets=(S1,),
                    edits=(Edit(SHADOW, ASKED, ""), Edit(SHADOW, after, after + later)))


CATALOGUE = [
    one("RND-1", "the approvals are read whatever is asked", (K1,), "    decided_by_people = {} if not approvals else {\n", "    decided_by_people = {\n"),
    one("RND-2", "an earlier result is shown as executed", (K2, K11), "    code, _, more = detail.partition(\":\")\n", "    code, _, more = detail.replace(\"dedup_hit\", \"executed\").partition(\":\")\n"),
    one("RND-3", "every denial is a person's", (K2,), "        found = DENIED_BY_PERSON if row[\"signed_denial\"] else DENIED_UNSIGNED\n", "        found = DENIED_BY_PERSON\n"),
    one("RND-4", "no denial is a person's", (K2, K11), "        found = DENIED_BY_PERSON if row[\"signed_denial\"] else DENIED_UNSIGNED\n", "        found = DENIED_UNSIGNED\n"),
    one("RND-5", "an approval whose time is over is one that has not run", (K2,), "        found = row[\"not_good\"] or APPROVED_NOT_RUN\n", "        found = APPROVED_NOT_RUN\n"),
    one("RND-6", "the proxy's answer is shown as executed", (K2,), "        found = row[\"proxy_answer\"] or STATE_EXECUTED\n", "        found = STATE_EXECUTED\n"),
    one("RND-7", "a run without evidence is executed", (K2,), "    elif stage == stages.RECORDED and row[\"evidence\"]:\n", "    elif stage == stages.RECORDED:\n"),
    one("RND-8", "a detail that is not a code is shown", (K2,), "    return found if found in APPROVAL_OUTCOMES else OTHER\n", "    return found\n"),
    one("RND-9", "why the broker refused is not read", (K2,), "        found = next((one for one in more.split(\",\") if one in (\n            APPROVAL_EXPIRED, APPROVAL_REVOKED)), code)\n", "        found = code\n"),
    one("RND-10", "the first proposal of a task counts", (K10,), "           ORDER BY p.task_id, p.created_at DESC, p.proposal_id DESC) last\n", "           ORDER BY p.task_id, p.created_at, p.proposal_id) last\n"),
    one("RND-11", "a proposal without a decision counts", (K10,), "           WHERE p.decision IS NOT NULL AND p.task_id = ANY(:ids)\n           ORDER BY p.task_id,", "           WHERE p.task_id = ANY(:ids)\n           ORDER BY p.task_id,"),
    one("RND-12", "what the policy decided is shown as a person's", (K9,), "    WHERE last.decision = '{DECISION_HUMAN_APPROVAL}'\n", "    WHERE TRUE\n"),
    one("RND-13", "a reconciler's code is not among them", (K6, K2), " \"engagement_killed\", \"not_decided_allow\",\n", " \"not_decided_allow\",\n"),
    one("RND-14", "the text is there without the switch", (K1, K3), "        if state.ledger_outcomes:  ", "        if True:  ", path=BASE),
    one("RND-15", "the text is never there", (K3,), "        if state.ledger_outcomes:  ", "        if False:  ", path=BASE),
    one("RND-16", "a value has no text", (K4,), "    \"HUMAN_APPROVAL:dedup_hit\": \"A person approved it. The same request had an earlier run. \"\n        \"Nothing was run again and there is no new evidence.\",\n", "", path=BASE),
    one("RND-17", "a text of nothing that is shown", (K4,), "LEDGER_OUTCOMES = {\n", "LEDGER_OUTCOMES = {\n    \"HUMAN_APPROVAL:done\": \"It is done.\",\n", path=BASE),
    one("RND-18", "a text that gives advice", (K5,), "\"HUMAN_APPROVAL\": \"The policy left it to a person.\"", "\"HUMAN_APPROVAL\": \"The policy left it to a person. Do not propose it again.\"", path=BASE),
    one("RND-19", "the adapter takes any value", (K7,), "        if not isinstance(task_ledger, bool) and task_ledger != WITH_APPROVALS:\n", "        if False:\n", path=ADAPTER),
    one("RND-20", "the adapter does not ask for the approvals", (K7,), "            system_fields = (ledger_with_approvals_of if self._approvals else ledger_of)(\n                engagement_id)\n", "            system_fields = ledger_of(engagement_id)\n", path=ADAPTER),
    one("RND-21", "the adapter does not set the flag", (K7,), "            if self._approvals:  ", "            if False:  ", path=ADAPTER),
    one("RND-22", "the header does not say that it is on", (K8,), "    return {**({\"ledger_approvals\": True} if reg.ledger_approvals else {}),\n", "    return {\n", path=SHADOW),
    one("RND-23", "the runner does not hand it over", (K8,), "                WITH_APPROVALS if reg.ledger_approvals else True)", "                True)", path=SHADOW),
    one("RND-24", "the switch without the ledger is registered", (K8W,), "    if reg.ledger_approvals and not reg.supervisor_task_ledger:\n", "    if False:\n", path=SHADOW),
    one("RND-25", "a second part of nothing", (L1,), "             set(parts.values()) - set(first)),\n", "             set()),\n", path=SHADOW),
    one("RND-26", "a first part that is a second one", (L1,), "set(parts) & set(first)),\n", "set()),\n", path=SHADOW),
    one("RND-27", "a first part with two second ones", (L1,), "             {one for one in parts.values() if list(parts.values()).count(one) > 1})):\n", "             set())):\n", path=SHADOW),
    one("RND-28", "a second part has no engagement of its first", (L2, L4), "    record_name = (reg.continuations or {}).get(record_name, record_name)\n", "", path=SHADOW,
        allowed_errors=("KeyError",)),
    one("RND-29", "a second part starts without the step", (L4,), "    problems = second_part_problems(reg, record_path.name, repo=repo, git=git)  # plan item 305\n", "    problems = []\n", path=SHADOW),
    one("RND-30", "a step that has not ended is enough", (L3,), "    ended = lines[-1].get(\"line\") == \"footer\" and lines[-1].get(\"exit_code\") == EXIT_OK\n", "    ended = True\n", path=SHADOW),
    one("RND-31", "a step that was stopped is enough", (L3,), "    ended = lines[-1].get(\"line\") == \"footer\" and lines[-1].get(\"exit_code\") == EXIT_OK\n", "    ended = lines[-1].get(\"line\") == \"footer\"\n", path=SHADOW),
    one("RND-32", "another observation's step is enough", (L3,), "    if (not ended or lines[0].get(\"engagement_id\") != engagement\n", "    if (not ended\n", path=SHADOW),
    one("RND-33", "another registration's step is enough", (L3,), "            or lines[0].get(\"registered_commit\") != reg.commit):\n", "            ):\n", path=SHADOW),
    one("RND-34", "only the step's first record is read", (L3,), "        number, last = number + 1, (name, done.stdout)\n", "        last = (name, done.stdout)\n        break\n", path=SHADOW),
    one("RND-35", "the header does not say what it continues", (L4,), "            **({\"continues\": reg.continuations[record_name]}\n               if record_name in (reg.continuations or {}) else {})}\n", "            }\n", path=SHADOW),
    one("RND-36", "the two registrations are not compared", (M4,), "    problems += approval_problems(reg) if not problems else []\n", "", path=SHADOW),
    one("RND-37", "another commit is the same", (M2,), "        if one.commit != reg.commit:\n", "        if False:\n", path=SHADOW),
    one("RND-38", "another first record is the same", (M2,), "        elif one.first_record != f\"", "        elif False and one.first_record != f\"", path=SHADOW),
    one("RND-39", "the networks are not compared", (M2,), "            if getattr(one, name) != getattr(reg.optional_actions, name):\n", "            if name == \"dns_server\" and getattr(one, name) != getattr(reg.optional_actions, name):\n", path=SHADOW),
    one("RND-40", "an action without an image is registered", (M2,), "        if len(missing) > 0:\n            differs(", "        if False:\n            differs(", path=SHADOW),
    one("RND-41", "a request among the records", (M2,), "        elif Path(one.request).parent == Path(reg.records_dir or \".\"):\n", "        elif False:\n", path=SHADOW),
    one("RND-42", "any time to answer", (M2,), "                0 < one.valid_for_seconds <= approval_registration.LONGEST_SECONDS):\n", "                0 < one.valid_for_seconds):\n", path=SHADOW),
    one("RND-43", "the signers' file need not be registered", (M2O,), "    if approvals and ALLOWED_SIGNERS not in (reg.files or ()):\n", "    if False:\n", path=SHADOW),
    one("RND-44", "a second part without a registration of approvals", (M2O,), "             if (reg.observations or {}).get(name) not in approvals]\n", "             if False]\n", path=SHADOW),
    one("RND-45", "any path of a request", (M2,), "    if not re.fullmatch(r\"[^\\s]+/[^/\\s]+\\.request\", request):\n", "    if False:\n", path=REGISTRATION),
    one("RND-46", "the step's runs are the second part's", (R1,), "                if (r[\"proposal_id\"] in mine) is wanted and r[\"run_id\"] not in before]\n", "                if not wanted and r[\"run_id\"] not in before]\n", path=READING,
        allowed_errors=("KeyError",)),
    one("RND-47", "the first part's runs are the step's", (R1,), "                if (r[\"proposal_id\"] in mine) is wanted and r[\"run_id\"] not in before]\n", "                if (r[\"proposal_id\"] in mine) is wanted]\n", path=READING),
    one("RND-48", "rows that went away are nothing", (R2,), "    if lost:\n", "    if False:\n", path=READING),
    one("RND-49", "any two records are two parts", (R3,), "    if len(its) != 2 or len(second) != 1 or second[0].header[\"continues\"] != its[0].name \\\n            or its[1] is not second[0]:\n", "    if len(its) != 2:\n", path=READING),
    one("RND-50", "an earlier result is new evidence", (R4,), "            \"new_evidence\": len(made_evidence),\n", "            \"new_evidence\": len([line for line in last.values() if line[\"decision\"] == \"APPROVE\"]),\n", path=READING),
    one("RND-51", "the first part has the rows of both", (R4,), "    for n, (run, its_rows) in enumerate(zip(parts, (first, second), strict=True), 1):\n", "    for n, (run, its_rows) in enumerate(zip(parts, (rows, second), strict=True), 1):\n", path=READING),
    one("RND-52", "the step's record is not asked for", (R5,), "    if in_parts != set(first_rows or {}) or in_parts != set(steps):\n", "    if in_parts != set(first_rows or {}):\n", path=READING,
        allowed_errors=("KeyError",)),
    one("RND-53", "the check after a run does not know second parts", (R6,), "        named = run_shadow.observed(reg)\n", "        named = reg.observations\n", path=READING),
    one("RND-54", "a step of anyone is the agent's", (C1, C3, C4N), "                        {\"agent\": False, \"owner\": True}[given.pop(\"by\", \"agent\")])\n", "                        given.pop(\"by\", \"\") is None)\n", path=CHECK),
    one("RND-55", "anything may follow the signature", (C2,), "-----END SSH SIGNATURE-----\\n?)\\Z\"", "-----END SSH SIGNATURE-----\\n?)\"", path=CHECK),
    one("RND-56", "the check's key stays", (C3, C4), "            path.unlink(missing_ok=True)\n", "            pass\n", path=CHECK),
    one("RND-57", "the registered signers' file is left", (C3,), "    (clone / SIGNERS_FILE).write_text(owner.signers_line())\n", "    (clone / \"x\").write_text(\"x\")\n", path=CHECK,
        allowed_errors=("CannotCheck",)),
    one("RND-58", "the approvals' registration keeps its commit", (C3,), "            approvals.write_text(put(approvals.read_text(), words))\n", "            approvals.write_text(approvals.read_text())\n", path=CHECK),
    one("RND-59", "every run has the first run's words", (C3,), "        self._nano(self.decides[min(run, len(self.decides)) - 1])\n", "        self._nano(self.decides[0])\n", path=CHECK),
    one("RND-60", "every proposal is called low", (C5,), "risks.pop() if risks else \"high\"", "risks[0] if risks else \"high\"", path=CHECK),
    one("RND-61", "a second part plans again", (C5,), "            plans = [] if rows else _plans(", "            plans = _plans(", path=CHECK),
    one("RND-62", "dry_run is not asked for its type", (S1, S3), 'SWITCHES = ("dry_run", "smoke", "shadow", "supervisor_task_ledger", "ledger_approvals")\n', 'SWITCHES = ("smoke", "shadow", "supervisor_task_ledger", "ledger_approvals")\n', path=SHADOW),
    one("RND-63", "smoke is not asked for its type", (S1, S3), 'SWITCHES = ("dry_run", "smoke", "shadow", "supervisor_task_ledger", "ledger_approvals")\n', 'SWITCHES = ("dry_run", "shadow", "supervisor_task_ledger", "ledger_approvals")\n', path=SHADOW),
    one("RND-64", "shadow is not asked for its type", (S1, S3), 'SWITCHES = ("dry_run", "smoke", "shadow", "supervisor_task_ledger", "ledger_approvals")\n', 'SWITCHES = ("dry_run", "smoke", "supervisor_task_ledger", "ledger_approvals")\n', path=SHADOW),
    one("RND-65", "supervisor_task_ledger is not asked for its type", (S1, S3), 'SWITCHES = ("dry_run", "smoke", "shadow", "supervisor_task_ledger", "ledger_approvals")\n', 'SWITCHES = ("dry_run", "smoke", "shadow", "ledger_approvals")\n', path=SHADOW),
    one("RND-66", "ledger_approvals is not asked for its type", (S1, S3), 'SWITCHES = ("dry_run", "smoke", "shadow", "supervisor_task_ledger", "ledger_approvals")\n', 'SWITCHES = ("dry_run", "smoke", "shadow", "supervisor_task_ledger")\n', path=SHADOW),
    one("RND-67", "a switch that has a truth is a bool", (S1, S2, S3), "            for name in SWITCHES if type(getattr(reg, name)) is not bool]\n", "            for name in SWITCHES if bool(getattr(reg, name)) not in (True, False)]\n", path=SHADOW),
    one("RND-68", "a number is a bool", (S1,), "            for name in SWITCHES if type(getattr(reg, name)) is not bool]\n", "            for name in SWITCHES if not isinstance(getattr(reg, name), int)]\n", path=SHADOW),
    moved("RND-69", "an empty registration goes first", "        return [(NOT_REGISTERED, f\"{', '.join(empty)} empty: the shadow is not registered\")]\n"),
    moved("RND-70", "the kinds are asked first", "    problems = shadow_problems(reg)                             # D69-NC-9, plan item 196\n"),
    one("RND-71", "the step does not ask the registration", (S3, M4), "    problems = shadow.registration_problems(reg, repo=repo)\n", "    problems = []\n", path="scripts/run_approved.py"),
]


if __name__ == "__main__":
    main({entry.id: entry for entry in CATALOGUE})
