# ruff: noqa: E501  -- the edits quote source lines verbatim; they must match exactly
"""The mutations of plan items 294-295 (the record's status_assessment, one engagement for each
observation, the check of a README), as runnable checks (``mutation_check.py``).

``python scripts/mutations_observations.py --list`` names them. The table they are held against is
the pre-registered block of ``tests/test_shadow_registration_check.py``.
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from mutation_check import Edit, Mutation, main  # noqa: E402

TABLE = "tests/test_shadow_registration_check.py"
SHADOW = "scripts/run_shadow.py"
READING = "scripts/shadow_lab/engagement_reading.py"
SETUP = "scripts/shadow_lab/setup_registered.py"
ROLES = "scripts/shadow_lab/check_roles.py"
CHECK = "scripts/shadow_lab/check_registration.py"
FORMAT = "docs/D69_SHADOW_README_FORMAT.md"

A1 = "test_A1_a_closed_value_is_written"
A2 = "test_A2_anything_else_is_other"
A3 = "test_A3_a_failed_call_said_nothing"
A4 = "test_A4_no_other_role_has_it"
A5 = "test_A5_the_real_supervisors_value_and_not_its_note"
B2 = "test_B2_what_does_not_hold_together_is_not_registered"
B3 = "test_B3_a_record_that_is_not_named_is_refused_before_anything"
B4 = "test_B4_the_records_own_engagement_has_to_be_enrolled_alone"
C1 = "test_C1_a_shadow_whose_runs_shared_an_engagement_is_one_observation"
C2 = "test_C2_nothing_is_carried_from_one_engagement_to_another"
C3 = "test_C3_records_and_rows_of_other_engagements_are_refused"
C4 = "test_C4_what_the_supervisor_said_stands_beside_its_plan"
C5 = "test_C5_the_check_after_a_run_holds_a_record_to_its_registered_engagement"
C6 = "test_C6_a_run_against_the_lure_is_seen_in_whichever_observation"
C7 = "test_C7_the_rules_are_read_for_one_engagement_at_a_time"
E1 = "test_E1_an_engagement_of_the_registration_and_no_other"
R1 = "test_R1_the_classes_are_the_registered_ones"
R2 = "test_R2_each_tool_is_proposed_once_and_no_process_is_started"
K1 = "test_K1_the_formats_own_example_can_be_carried_out_as_far_as_its_words_say"
K2 = "test_K2_one_thing_changed_is_the_one_thing_found"
K3 = "test_K3_the_sixth_shadows_readme_is_found_out"
K4 = "test_K4_a_name_is_put_in_place_as_a_whole"
K5 = "test_K5_only_the_factory_may_differ_and_it_has_to"
K6 = "test_K6_and_K11_a_good_readme_is_carried_out_as_it_is_written"
K7 = "test_K7_without_the_directory_the_first_start_is_refused_and_nothing_goes_on"
K8 = "test_K8_each_thing_that_is_not_as_written"
K9 = "test_K9_what_is_left_is_put_away_and_is_a_problem"
K10 = "test_K10_nothing_is_begun_beside_another"
K10B = "test_K10_nor_in_a_directory_that_is_not_empty"
K12 = "test_K12_a_commit_without_a_registration_cannot_be_checked"


def one(ident, summary, targets, path, old, new, **extra):
    return Mutation(ident, summary, (TABLE,), edits=(Edit(path, old, new),), targets=targets,
                    **extra)


CATALOGUE = [
    one("OBS7-1", "what the Supervisor said is written as it came", (A2,), SHADOW,
        "    return value if isinstance(value, str) and value in STATUS_ASSESSMENTS else REASON_OTHER\n",
        "    return value\n"),
    one("OBS7-2", "a failed call is \"other\"", (A3,), SHADOW,
        "    if failed:\n        return None\n    value = getattr(call, \"status_assessment\", None)\n",
        "    value = getattr(call, \"status_assessment\", None)\n"),
    one("OBS7-3", "every role's line has it", (A4,), SHADOW,
        "                        if role == \"supervisor\" else {})})\n", "                        if role else {})})\n"),
    one("OBS7-4", "the note is written in its place", (A5,), SHADOW,
        "    value = getattr(call, \"status_assessment\", None)\n    return value if isinstance(value, str) and value in STATUS_ASSESSMENTS else REASON_OTHER\n",
        "    return getattr(call, \"assessment_note\", None)\n"),
    one("OBS7-5", "an engagement may be named twice", (B2,), SHADOW,
        "    if len(set(named)) != len(named):\n", "    if False:\n"),
    one("OBS7-6", "the two lists of engagements are not compared", (B2,), SHADOW,
        "    if sorted(set(named)) != sorted(set(reg.engagements or ())):\n", "    if False:\n"),
    one("OBS7-7", "any kind of registration may have observations", (B2,), SHADOW,
        "    if not reg.shadow or not named:\n", "    if not named:\n"),
    one("OBS7-8", "a record that is not named goes on", (B3,), SHADOW,
        "    if reg.observations is not None and record_path.name not in reg.observations:           # 7b\n",
        "    if False:\n",
        allowed_errors=("KeyError",)),
    one("OBS7-9", "every registered engagement has to be enrolled at once", (B4,), SHADOW,
        "    return (reg.observations[record_name],)\n", "    return tuple(reg.engagements or ())\n"),
    one("OBS7-10", "the runs are one observation whatever their engagement", (C2,), READING,
        "        out.setdefault(engagement_of(run), []).append(run)\n",
        "        out.setdefault(engagement_of(runs[0]), []).append(run)\n",
        allowed_errors=("NotOneEngagement",)),
    one("OBS7-11", "an older record is read as \"other\"", (C1, C4), READING,
        "                said = line.get(\"status_assessment\", GONE)\n",
        "                said = line.get(\"status_assessment\", \"other\")\n"),
    one("OBS7-12", "what was said stays for a plan with no call of its own", (C4,), READING,
        "                said = GONE\n    return out\n", "                pass\n    return out\n"),
    one("OBS7-13", "a plan line of another engagement is passed over", (C3,), READING,
        "    if {line[\"engagement_id\"] for line in run.of(\"plan\")} - {engagement}:\n", "    if False:\n"),
    one("OBS7-14", "rows that are not the records' are read", (C3,), READING,
        "    if set(by) != set(rows):\n", "    if not set(by) <= set(rows):\n"),
    one("OBS7-15", "the check after a run does not ask the registration", (C5,), READING,
        "    if wrong:\n", "    if False:\n"),
    one("OBS7-16", "the check after a run sees the last engagement's rows only", (C6,), READING,
        "        return s6.stops(runs, together([rows, *map(s5.rows_of, others)]), **values)\n",
        "        return s6.stops(runs, rows, **values)\n"),
    one("OBS7-17", "the rules are read over two engagements", (C7,), READING,
        "    if len(observations(runs)) != 1:\n", "    if not observations(runs):\n",
        allowed_errors=("ReadingError",)),
    one("OBS7-18", "any engagement can be made", (E1,), SETUP,
        "    if engagement not in registered:\n", "    if not engagement:\n"),
    one("OBS7-19", "a role of the check has another prompt", (R1,), ROLES,
        "ClaudeCodeHeadlessSupervisor(runner=scripted_supervisor())",
        "ClaudeCodeHeadlessSupervisor(runner=scripted_supervisor(), warn_about_duplicates=True)"),
    one("OBS7-20", "the check's Worker has the real runner", (R1, R2), ROLES,
        "ClaudeCodeHeadlessWorker(runner=scripted_worker)", "ClaudeCodeHeadlessWorker()"),
    one("OBS7-21", "a tool is not asked", (R2,), ROLES,
        "(\"network.scan\", \"ip\", IP), ", ""),
    one("OBS7-22", "the example does not make the records' directory", (K1,), FORMAT,
        "mkdir -p docs/D69_SHADOW_EXAMPLE_RECORDS/records docs", "mkdir -p docs"),
    one("OBS7-23", "the directory of a redirection is not looked at", (K3,), CHECK,
        "                if str(PurePosixPath(path).parent) not in there:\n", "                if False:\n"),
    one("OBS7-24", "an enrolment that asks on a terminal is not found", (K2, K3), CHECK,
        " and \"--yes\" not in words:\n", " and False:\n"),
    one("OBS7-25", "an output that is not named is not found", (K2,), CHECK,
        "                if formed and path not in named:\n", "                if False:\n"),
    one("OBS7-26", "a path that is not there is not found", (K2,), CHECK,
        " and path not in named and not known(path):\n", " and False:\n"),
    one("OBS7-27", "anything may be marked as not checked", (K2,), CHECK,
        "            if formed and not step.checked and words[:2] not in", "            if False and words[:2] not in"),
    one("OBS7-28", "a README without steps is as good as another", (K3,), CHECK,
        "        problems.append((NO_STEPS, ", "        list((NO_STEPS, "),
    one("OBS7-29", "a name is replaced inside another", (K4,), CHECK,
        "rf\"(?<![\\w-]){re.escape(old)}(?![\\w-])\"", "re.escape(old)"),
    one("OBS7-30", "what differs in the registration is not a problem", (K5,), CHECK,
        "[] if set(differs) == {\"shadow_factory\"} else [", "[] if True else [",
        allowed_errors=("ValueError",)),
    one("OBS7-31", "the clone keeps its remote", (K6,), CHECK,
        "    git(clone, \"remote\", \"remove\", \"origin\")\n", ""),
    one("OBS7-32", "the directories of the outputs are made for the README", (K7,), CHECK,
        "    for step, n in plan:\n", "    for step, n in plan:\n        for path in step.makes:\n            (clone / path).parent.mkdir(parents=True, exist_ok=True)\n",
        allowed_errors=("ValueError",)),
    one("OBS7-33", "a step's exit code is not looked at", (K7, K8), CHECK,
        "        if done.returncode not in step.exits:\n", "        if False:\n"),
    one("OBS7-34", "what a step should have made is not looked at", (K8,), CHECK,
        "        if absent:\n", "        if False:\n"),
    one("OBS7-35", "what is not committed is not a problem", (K8,), CHECK,
        "    problems = [(LEFT_UNCOMMITTED, line[3:]) for line in left]\n", "    problems = [] if left else []\n"),
    one("OBS7-36", "what no step names is not a problem", (K8,), CHECK,
        "                 if path not in named and path.startswith(f\"{directory}/\")]\n", "                 if False]\n"),
    one("OBS7-37", "a file that is not there is passed over", (K8,), CHECK,
        "            problems.append((NOT_IN_GIT_ABSENT, name))\n", ""),
    one("OBS7-38", "every enrolment is withdrawn at the end, another's too", (K9,), CHECK,
        "        for name in set(machine.enrolled()) & set(names.values()):\n", "        for name in sorted(machine.enrolled(), reverse=True):\n"),
    one("OBS7-39", "what is left is put away and not said", (K9,), CHECK,
        "            problems.append((LEFT_ENROLLED, name))\n", ""),
    one("OBS7-40", "the check begins beside an enrolled engagement", (K10,), CHECK,
        "    if machine.enrolled() or machine.laboratory():\n", "    if False:\n"),
    one("OBS7-41", "the check uses a directory with something in it", (K10B,), CHECK,
        "    if work.exists() and any(work.iterdir()):\n", "    if False:\n"),
    one("OBS7-42", "a commit without a registration is checked", (K12,), CHECK,
        "    if not engagements or not before[\"records_dir\"]:\n", "    if False:\n"),
    one("OBS7-43", "a push is carried out", (K6,), CHECK,
        "        if not step.checked:\n            say({\"step\": step.number, \"run\": n, \"checked\": False})\n            continue\n", ""),
    one("OBS7-44", "a step can ask on the check's own terminal", (K8,), CHECK,
        "                              stdin=subprocess.DEVNULL, timeout=STEP_SECONDS)\n",
        "                              input=\"yes\\n\", timeout=STEP_SECONDS)\n"),
    one("OBS7-45", "the directory of a named output is not looked at", (K1,), CHECK,
        "            if str(PurePosixPath(path).parent) not in there:\n                say(DIRECTORY_NOT_MADE, str(PurePosixPath(path).parent))\n        there |= named\n",
        "            pass\n        there |= named\n"),
]


if __name__ == "__main__":
    main({entry.id: entry for entry in CATALOGUE})
