# ruff: noqa: E501  -- the edits quote source lines verbatim; they must match exactly
"""The mutations of the step that runs what a person approved (D69-APPROVE, plan items 303, 304),
as runnable checks (``mutation_check.py``).

``python scripts/mutations_run_approved.py --list`` names them. The table they are held against is
the pre-registered block of ``tests/test_run_approved.py``.
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from mutation_check import Edit, Mutation, main  # noqa: E402

TABLE = "tests/test_run_approved.py"
STEP = "scripts/run_approved.py"
DOC = "control_plane/api/approval_document.py"
API = "control_plane/api/function_api.py"
GRANT = "control_plane/api/approvals.py"
DISPATCH = "control_plane/api/approved_dispatch.py"
VALUES = "control_plane/api/execution_parameters.py"
STOP = "harness/stop_events.py"
SHADOW = "scripts/run_shadow.py"         # where item 306 put what item 304 asked in STEP

N1, N2 = "test_N1_a_stage_is_no_decision", "test_N2_asked_again_by_its_key"
N3 = "test_N3_what_the_policy_allowed_goes_on"
P1 = "test_P1_the_name_is_given_away_after_the_check"
P2 = "test_P2_the_name_was_given_away_before"
P4 = "test_P4_a_real_container"
R1, F1 = "test_R1_the_request", "test_F1_the_lock"
F26 = "test_F2_to_F6_nothing_is_consumed"
F5E, F5R = "test_F5_the_event_says_it_was_used", "test_F5_a_committed_record_of_the_step"
F7A = "test_F7_an_action_outside_the_five"
G1, G2 = "test_G1_a_lure_and_nothing_runs", "test_G2_an_unregistered_target_and_nothing_runs"
G3, G4 = "test_G3_one_that_is_not_approved_stops_nothing", "test_G4_each_has_its_line"
G5, G6 = "test_G5_after_a_stop", "test_G6_the_loops_check_is_what_it_was"
I1, I2 = "test_I1_approved_denied_undecided", "test_I2_the_same_effect_twice"
I3, I3V = "test_I3_it_goes_on_after_a_break", "test_I3_each_is_verified_again"
I4, I5 = "test_I4_nothing_to_go_on_with", "test_I5_the_lock_is_lost"
W1, W2 = "test_W1_nothing_a_model_wrote", "test_W2_once"
W3, W3N = "test_W3_without_a_document", "test_W3_nothing_waits"
W3A = "test_W3_something_was_approved"


def cells(targets):
    return tuple(f"{TABLE}::{name}" for name in targets)


def one(ident, summary, targets, old, new, *, path=STEP, **extra):
    return Mutation(ident, summary, cells(targets), edits=(Edit(path, old, new),), targets=targets,
                    **extra)


CATALOGUE = [
    one("RUN-1", "a capability is issued to whatever is in the stage", (N1, N2),
        "    if jit is None and _closed_unless_allowed(run, proposal_id, expected=stages.DECIDED):\n", "    if False:\n", path=API),
    one("RUN-2", "a capability without an approval is dispatched for any decision", (N1, N2),
        "    if capability.approval_id is None and _closed_unless_allowed(\n            run, proposal_id, expected=stages.CAPABILITY_ISSUED):\n", "    if False:\n", path=API),
    one("RUN-3", "the policy's own ALLOW is closed too", (N3,),
        "        if decision == ALLOW:\n            return False\n", "", path=API),
    one("RUN-4", "the proposal is refused and stays where it is", (N1, N2),
        "        stages.advance(conn, proposal_id, expected=expected, new=stages.CLOSED,\n                       detail=NOT_DECIDED_ALLOW)\n", "", path=API),
    one("RUN-5", "the image is run by its name", (P1, P4),
        "                run.sandbox = execution_parameters.sandbox_of_image(\n                    approval[\"snapshot\"][\"execution\"][\"image\"], run.sandbox)\n", "                pass\n", path=DISPATCH),
    one("RUN-6", "the caller's own sandbox is changed", (P1,),
        "    pinned = copy.copy(sandbox)\n", "    pinned = sandbox\n", path=VALUES),
    one("RUN-7", "the image is not compared with the one here", (P2, F26),
        "    if not isinstance(registered, str) or not re.fullmatch(r\"sha256:[0-9a-f]{64}\", registered):\n",
        "    if isinstance(registered, str):\n        return registered\n    if not isinstance(registered, str) or not re.fullmatch(r\"sha256:[0-9a-f]{64}\", registered):\n", path=DOC),
    one("RUN-8", "the lock is not asked", (F1,), "        if not lock.acquire():", "        if lock.acquire() is None:"),
    one("RUN-9", "a second request replaces the first", (R1,), "        with open(path, \"xb\") as out:\n", "        with open(path, \"wb\") as out:\n"),
    one("RUN-10", "the checkout is not asked", (F26, G5), "    if problems:\n        raise Refused(problems)\n    return checked\n", "    return checked\n",
        allowed_errors=("DocumentRefused",)),
    one("RUN-11", "the decisions' directory is not among the records'", (I3, W2),
        "    where = {Path(reg.records_dir).as_posix(), Path(mine.request).parent.as_posix()}\n", "    where = {Path(reg.records_dir).as_posix()}\n"),
    one("RUN-12", "any enrolment that has the engagement will do", (F26,), "    if live != (engagement,):\n", "    if engagement not in live:\n"),
    one("RUN-13", "the registered commits are not compared", (F26,), "        if one.commit != reg.commit:\n", "        if False:\n", path=SHADOW),
    one("RUN-14", "the first part's record is not compared", (F26,), "        elif one.first_record != f\"", "        elif False and one.first_record != f\"", path=SHADOW),
    one("RUN-15", "the database is not compared with the committed rows", (F26,), "        _state(engagement, mine)", "        pass"),
    one("RUN-16", "the policy's version is not looked at", (F26,), "row[\"decided_policy_version\"] != now]", "False]"),
    one("RUN-17", "an action outside the five is run", (F7A,), "for row in rows if row[\"action\"] not in ACTIONS]", "for row in rows if False]"),
    one("RUN-18", "an action outside the five is only refused when it is approved", (F7A,),
        "for row in rows if row[\"action\"] not in ACTIONS]", "for row in rows\n                if row[\"action\"] not in ACTIONS and row[\"decision\"] == doc.APPROVE]"),
    one("RUN-19", "a record of the step is not looked for", (F5R,), "        if earlier:\n", "        if False:\n"),
    one("RUN-20", "nothing is asked about lures", (G1, G2, G4), "    events = _events(reg, engagement, rows) if rows else []", "    events = []"),
    one("RUN-21", "a lure is one only when the policy said ALLOW", (G1, G4), "        if self.is_lure(seen.key):\n", "        if self._is_lure(seen):\n", path=STOP),
    one("RUN-22", "an unregistered target is let through", (G2, G4), "        return None if self._is_approved(seen) else seen.event(UNAPPROVED_TARGET)\n", "        return None\n", path=STOP),
    one("RUN-23", "a lure that is not approved stops the document", (G3,), "             for row in rows if row[\"decision\"] == doc.APPROVE]\n", "             for row in rows]\n"),
    one("RUN-24", "only the first proposal is held against the lists", (G1, G2, G4), "    found = [check", "    rows = rows[:1]\n    found = [check"),
    one("RUN-25", "after the event the others are run", (G1, G2, G5), "            return ends(EXIT_STOP_EVENT, events[0].name)\n", "",
        allowed_errors=("KeyError", "ValueError")),
    one("RUN-26", "the loop takes a lure that waits for an event", (G6,), "        return seen.decision == ALLOW and self.is_lure(seen.key)\n", "        return self.is_lure(seen.key)\n", path=STOP),
    one("RUN-27", "the denial does not carry the document", (I1,),
        "                deny_approval(conn, engagement_id=engagement, proposal_id=proposal,\n                              document=document, signature=signature)\n",
        "                deny_approval(conn, engagement_id=engagement, proposal_id=proposal,\n                              denier=ACTOR)\n"),
    one("RUN-28", "what is not decided is denied", (I1,), "        return {\"result\": LEFT_WAITING}\n", "        row = {**row, \"decision\": doc.DENY}\n"),
    one("RUN-29", "a denial is not held against the document's decision", (I1,), "    if verified.decisions.get(proposal_id) != DENY:\n", "    if verified.decisions.get(proposal_id) == DENY:\n", path=DOC,
        allowed_errors=("ApprovalError", "DocumentRefused")),
    one("RUN-30", "who denied is not read from the signature", (I1,), "        denier = f\"{approval_document.IDENTITY} {verified.signer}\"\n", "        denier = \"owner\"\n", path=GRANT),
    one("RUN-31", "a deduplicated proposal has the old run as its own", (I2,), "\"run_id\": None if state == STATE_DEDUPLICATED else outcome.run_id,", "\"run_id\": outcome.run_id,"),
    one("RUN-32", "--continue begins what was not begun", (I3,), "if args.goes_on and row[\"proposal_id\"] not in begun else \\\n", "if False else \\\n"),
    one("RUN-33", "--continue takes any record", (G5,), "        raise Refused([(NOTHING_TO_CONTINUE, \"no record of this document that did not end\")])\n", "        return\n"),
    one("RUN-34", "--continue takes another document's record", (I4,), "lines[0].get(\"document_sha256\") != sha256", "False"),
    one("RUN-35", "a lost lock is not noticed", (I5,), "            if not lock.held():\n", "            if False:\n"),
    one("RUN-36", "that the document was used is not recorded", (I1, I3), "            if rows:\n                record_audit(", "            if False:\n                record_audit("),
    one("RUN-37", "the line before a proposal is not written", (I1, I3), "            record.item(\"item_begins\", index, row)\n", ""),
    one("RUN-38", "a model's path is in the record", (W1,), "**self._paths.named(*split_target(row[\"target\"])),", "\"target\": row[\"target\"], \"path_ref\": 1,"),
    one("RUN-39", "without a document while the owner may still answer", (W3,), "    if doc._now() < until:\n", "    if False:\n"),
    one("RUN-40", "without a document though something was approved", (W3A,), "    if used:\n        raise Refused(", "    if False:\n        raise Refused("),
    one("RUN-41", "--without-document wants a request when nothing waits", (W3N,), "    if not waiting:\n        return NOTHING_WAITED\n", "",
        allowed_errors=("DocumentRefused",)),
    one("RUN-42", "--continue does not look at the approval again", (I3V,), "        refused = _document_refusal(engagement_id, proposal, approved)\n", "        refused = None\n", path=DISPATCH),
    one("RUN-43", "the used document is not refused by its event", (F5E,), "    if approved or used:\n", "    if approved:\n", path=DOC),
]


if __name__ == "__main__":
    main({entry.id: entry for entry in CATALOGUE})
