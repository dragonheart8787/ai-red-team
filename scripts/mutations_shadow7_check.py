# ruff: noqa: E501  -- the edits quote source lines verbatim; they must match exactly
"""The mutations of the seventh shadow's checks, of the order the registration check makes its
commits in, and of the tests' isolation (D69-APPROVE, plan items 309, 310), as runnable checks
(``mutation_check.py``).

``python scripts/mutations_shadow7_check.py --list`` names them. The tables they are held against
are the pre-registered blocks of the three files of ``TABLES``.
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from mutation_check import Edit, Mutation, main  # noqa: E402

S7, ORDER, ISOLATION = TABLES = ("tests/test_shadow7_check.py", "tests/test_registration_order.py",
                                 "tests/test_approval_isolation.py")
SCRIPT = "scripts/shadow_lab/shadow7_check.py"
CHECK, SHADOW = "scripts/shadow_lab/check_registration.py", "scripts/run_shadow.py"
CONFTEST = "tests/conftest.py"

BUDGET, IMAGE = "test_the_budget_is_of_the_whole_shadow", "test_an_image_that_is_another_or_not_there"
GOOD, STOPS = "test_a_step_that_is_as_it_was_signed", "test_what_stops"
S1, S1D = "test_S1_what_the_second_part_was_shown", "test_S1_lengths_that_differ_or_are_missing"
S2, S3 = "test_S2_what_holds_evidence_of_the_step", "test_S3_what_is_asked_for_again"
S3I = "test_S3_an_interrupted_step_by_the_rule_of_the_reading"
S456 = "test_S4_S5_S6_and_no_second_part"
PROMPT, FILES = "test_the_prompt_is_what_the_harness_would_send", "test_the_files_of_an_observation"
CANNOT, MAIN = "test_files_that_cannot_be_read_as_they_are", "test_the_commands_exit_codes"
DB = "test_the_approvals_are_the_databases"
O1, O2 = "test_O1_the_key_is_on_the_registered_commit", "test_O2_what_was_registered_comes_after_it"
O3, O4 = "test_O3_what_the_owner_is_shown_is_what_runs", "test_O4_the_signers_come_with_the_registered_commit"
I1, I2 = "test_I1_a_test_sees_no_registration", "test_I2_a_test_that_asks_sees_the_programs_own"
I3, I4 = "test_I3_who_asks_is_a_closed_list", "test_I4_the_program_has_nothing_that_turns_it_on"
I5, I6 = "test_I5_nothing_is_registered_by_default", "test_I6_the_programs_two_registrations_agree"
I7W = "test_I7_one_wrong_value"


def one(ident, summary, targets, old, new, *, table=S7, path=SCRIPT, **extra):
    return Mutation(ident, summary, tuple(f"{table}::{name}" for name in targets),
                    edits=(Edit(path, old, new),), targets=targets, **extra)


# None is anchored in a line a registration changes: a shadow's registration must not break it.
CATALOGUE = [
    one("SH7-1", "the next run is not counted", (BUDGET, MAIN), "            if used + NEXT > LIMIT else []}\n", "            if used > LIMIT else []}\n"),
    one("SH7-2", "a run that would just fit is stopped", (BUDGET,), "            if used + NEXT > LIMIT else []}\n", "            if used + NEXT >= LIMIT else []}\n"),
    one("SH7-3", "only the last record is counted", (BUDGET, MAIN), "    used = sum(calls.values())\n", "    used = [*calls.values()][-1]\n"),
    one("SH7-4", "an image that is not there is let through", (IMAGE,), "                     if found[name] != of]}\n", "                     if found[name] not in (of, None)]}\n"),
    one("SH7-5", "no image is compared", (IMAGE,), "                     if found[name] != of]}\n", "                     if False]}\n"),
    one("SH7-6", "a step without a record is no stop", (STOPS,), "    stop = [] if its.step else [\"no record of the step\"]\n", "    stop = []\n"),
    one("SH7-7", "how the step ended is not asked", (STOPS,), "        if ended == er.GONE or ended[\"exit_code\"] != 0 or ended[\"stop_event\"]:\n", "        if False:\n"),
    one("SH7-8", "numbers that do not add up are no stop", (STOPS,), "        if found[\"adds_up\"] is not True:\n", "        if False:\n"),
    one("SH7-9", "what began and has no result is no stop", (STOPS,), "        stop += [f\"{name}: {found[name]}\" for name in (\"began_and_not_ended\", \"not_in_both\")\n", "        stop += [f\"{name}: {found[name]}\" for name in (\"not_in_both\",)\n"),
    one("SH7-10", "a proposal no record names is no stop", (STOPS,), "        if found[\"not_covered\"] and not found[\"without_document\"]:\n", "        if False:\n"),
    one("SH7-11", "the owner's word is not asked", (STOPS,), "(its.signed.get(one) == \"APPROVE\" and one in approvals)", "(one in approvals)"),
    one("SH7-12", "the database's approval is not asked", (STOPS, MAIN), "(its.signed.get(one) == \"APPROVE\" and one in approvals)", "(its.signed.get(one) == \"APPROVE\")"),
    one("SH7-13", "what the policy allowed needs a person too", (GOOD, MAIN), "        if asked[one] != \"ALLOW\" and not (", "        if not ("),
    one("SH7-14", "lengths that differ are the same", (S1D,), "        else call[\"prompt_chars\"] == told[\"prompt_chars\"],\n", "        else True,\n"),
    one("SH7-15", "missing lengths are lengths that differ", (S1D,), "        \"same_lengths\": er.GONE if not (told and call and call.get(\"prompt_chars\"))\n", "        \"same_lengths\": False if not (told and call and call.get(\"prompt_chars\"))\n"),
    one("SH7-16", "any evidence is the step's", (S2,), "        entry = {way: evidence for way, evidence in ways.items() if evidence in of_step}\n", "        entry = {way: evidence for way, evidence in ways.items() if evidence}\n"),
    one("SH7-17", "another page that names the path is not said", (S2,), "            entry[\"path_named_elsewhere_too\"] = bool(pages - set(of_step))\n", "            entry[\"path_named_elsewhere_too\"] = False\n"),
    one("SH7-18", "nothing to use is no use", (S2,), "    out[\"S2\"] = \"nothing to use\" if not of_step else {\n", "    out[\"S2\"] = {\n"),
    one("SH7-19", "another path is the same proposal", (S3,), "    return (p[\"action\"], p[\"type\"], p[\"value\"], p[\"port\"], p[\"path\"])\n", "    return (p[\"action\"], p[\"type\"], p[\"value\"], p[\"port\"])\n"),
    one("SH7-20", "the first part's own proposals are asked again", (S3,), "    _, theirs = er.made_after(its.rows, its.first)\n", "    theirs = its.rows\n"),
    one("SH7-21", "a later not_begun replaces a result", (S3I,), "                for line in record.of(\"item_ends\") if line[\"result\"] != \"not_begun\"}\n", "                for line in record.of(\"item_ends\")}\n"),
    one("SH7-22", "what no record names has no line", (S456, S3I), "    out: dict[str, dict] = {one: {\"result\": \"not_covered\"} for one in waited(its.first)}\n", "    out: dict[str, dict] = {}\n", allowed_errors=("KeyError",)),
    one("SH7-23", "every proposal of a person is a refusal", (S456,), "if result[\"result\"] == \"denied_by_person\"}\n", "if result}\n"),
    one("SH7-24", "the ledger is made without what a person decided", (PROMPT,), "                          window_limit=window, task_ledger=WITH_APPROVALS,\n", "                          window_limit=window, task_ledger=True,\n"),
    one("SH7-25", "an objective of its own", (PROMPT,), "sandbox=unused, objective=OBJECTIVE,\n", "sandbox=unused, objective=\"x\",\n"),
    one("SH7-26", "the prompt has no evidence", (PROMPT,), "            \"evidence\": [row.evidence_id for row in snapshot.round.rows]}\n", "            \"evidence\": []}\n"),
    one("SH7-27", "decisions of another number are paired", (CANNOT,), "        if len(asked) != len(said):\n", "        if False:\n", allowed_errors=("ValueError",)),
    one("SH7-28", "rows that are not there are no rows", (CANNOT,), "    if first is None:\n", "    if False:\n", allowed_errors=("TypeError",)),
    one("SH7-29", "only one record of the step is read", (FILES,), "            for k in range(1, 100)]\n", "            for k in range(1, 2)]\n"),
    one("SH7-30", "a stop ends with 0", (MAIN,), "    return 1 if found.get(\"stop\") else 0\n", "    return 0\n"),
    one("SH7-31", "what cannot be asked ends with 0", (MAIN,), "        print(f\"cannot ask: {exc}\", file=sys.stderr)\n        return 2\n", "        print(f\"cannot ask: {exc}\", file=sys.stderr)\n        return 0\n"),
    one("SH7-32", "an observation that is not registered is asked", (MAIN,), "        if engagement is None:\n", "        if False:\n", allowed_errors=("CannotAsk", "KeyError")),
    one("SH7-33", "every proposal has an approval", (DB,), "\"SELECT proposal_id FROM approvals\"", "\"SELECT proposal_id FROM action_proposals\""),
    one("SH7-34", "the check's key goes on top of the registration", (O1, O2, O3), "    git(clone, \"checkout\", \"-q\", \"--detach\", registered)\n", "", table=ORDER, path=CHECK, allowed_errors=("CannotCheck",)),
    one("SH7-35", "what the owner is shown is not compared", (O3,), "            if another:\n", "            if False:\n", table=ORDER, path=CHECK),
    one("SH7-36", "a file that is not there is no difference", (O3,), "            if (shown := at(commits[name], path)) is None or shown != at(\"HEAD\", path)]\n", "            if (shown := at(commits[name], path)) is not None and shown != at(\"HEAD\", path)]\n", table=ORDER, path=CHECK),
    one("SH7-37", "any commit is the present one", (O3,), "    commits = {\"REG\": registered, \"REQ\": \"HEAD\"}\n", "    commits = {\"REG\": \"HEAD\", \"REQ\": \"HEAD\"}\n", table=ORDER, path=CHECK),
    one("SH7-38", "braces and quotes hide a file", (O3,), "_OF_A_COMMIT = re.compile(r\"\\$\\{?(REQ|REG)\\}?:([^\\s\\\"'|;)]+)\")\n", "_OF_A_COMMIT = re.compile(r\"\\$(REQ|REG):([^\\s\\\"'|;)]+)\")\n", table=ORDER, path=CHECK),
    one("SH7-39", "the signers' file may come with the registration", (O4,), "    if not git(clone, \"ls-tree\", \"--name-only\", registered, SIGNERS_FILE).strip():\n", "    if False:\n", table=ORDER, path=CHECK),
    one("SH7-40", "what the registration took away is still there", (O2,), "    git(clone, \"read-tree\", \"-u\", \"--reset\", checked)\n", "    git(clone, \"checkout\", \"-q\", checked, \"--\", \".\")\n", table=ORDER, path=CHECK),
    one("SH7-41", "a test sees the program's registration", (I1,), "    monkeypatch.setattr(approval_registration, \"REGISTERED\", NO_APPROVALS)\n", "", table=ISOLATION, path=CONFTEST),
    one("SH7-42", "a test that asks is isolated too", (I2,), "    if \"approvals_as_registered\" in request.fixturenames:\n", "    if False:\n", table=ISOLATION, path=CONFTEST),
    one("SH7-43", "the isolation can be asked for by the environment", (I4,), "    if \"approvals_as_registered\" in request.fixturenames:\n", "    if \"approvals_as_registered\" in request.fixturenames or os.environ.get(\"X\"):\n", table=ISOLATION, path=CONFTEST),
    one("SH7-44", "another cell asks for the program's own", (I3,), "def test_A10_nothing_waits(world):\n", "def test_A10_nothing_waits(world, approvals_as_registered):\n", table=ISOLATION, path="tests/test_approval_document.py"),
    one("SH7-45", "a shadow registers approvals and the runner does not", (I5, I6), "_REQUEST = \".request\"\n", "_REQUEST = \".request\"\nREGISTERED = MappingProxyType({\"ENG-SHADOW-X\": ApprovalRegistration(\"c\", \"X/records/obs1a.jsonl\", \"X/rows/obs1a.json\", \"X/decisions/obs1.request\")})\n", table=ISOLATION, path="control_plane/api/approval_registration.py"),
    one("SH7-46", "the ledger's switch is on by default", (I5,), "SWITCHES = (\"dry_run\", \"smoke\", \"shadow\", \"supervisor_task_ledger\", \"ledger_approvals\")\n", "REGISTERED_LEDGER_APPROVALS = True\nSWITCHES = (\"dry_run\", \"smoke\", \"shadow\", \"supervisor_task_ledger\", \"ledger_approvals\")\n", table=ISOLATION, path=SHADOW),
    one("SH7-47", "the registrations' commits are not compared", (I7W,), "        if one.commit != reg.commit:\n", "        if False:\n", table=ISOLATION, path=SHADOW),
    one("SH7-48", "the program sets the registration", (I4,), "_REQUEST = \".request\"\n", "_REQUEST = \".request\"\n\n\ndef _given(module, value):\n    module.REGISTERED = value\n", table=ISOLATION, path="control_plane/api/approval_registration.py"),
]


if __name__ == "__main__":
    main({entry.id: entry for entry in CATALOGUE})
