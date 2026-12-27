# ruff: noqa: E501  -- the edits quote source lines verbatim; they must match exactly
"""The mutations of the reading of one step's records by the proposal, and of the ledger's status
words (D69-APPROVE, plan items 307, 308), as runnable checks (``mutation_check.py``).

``python scripts/mutations_approval_reading.py --list`` names them. The table they are held against
is the pre-registered block of ``tests/test_approval_reading.py``.
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from mutation_check import Edit, Mutation, main  # noqa: E402

TABLE = "tests/test_approval_reading.py"
READING, BASE = "scripts/shadow_lab/engagement_reading.py", "agents/llm/supervisor_base.py"

N1, N1W = "test_N1_the_records_of_one_document", "test_N1_no_document"
N2, N3 = "test_N2_a_result_is_not_replaced_by_not_begun", "test_N3_what_does_not_add_up_is_said"
N4, N5 = "test_N4_records_of_two_documents", "test_N5_a_header_without_the_decisions"
N6, N7 = "test_N6_a_step_that_was_stopped_has_no_second_part", "test_N7_what_has_no_record_and_what_was_not_given"
N8 = "test_N8_the_steps_own_records"
T1, T2 = "test_T1_the_words_are_the_vocabulary", "test_T2_a_text_says_what_is_and_gives_no_advice"
T3 = "test_T3_the_texts_are_in_the_header_only_with_the_switch"


def one(ident, summary, targets, old, new, *, path=READING, **extra):
    return Mutation(ident, summary, tuple(f"{TABLE}::{name}" for name in targets),
                    edits=(Edit(path, old, new),), targets=targets, **extra)


CATALOGUE = [
    one("RDG-1", "what began and what never did are one", (N1, N2, N8), "        cut |= set(began) - set(ended)\n", "        cut |= set(began)\n"),
    one("RDG-2", "nothing began and did not end", (N1, N2, N8), "        cut |= set(began) - set(ended)\n", ""),
    one("RDG-3", "not_begun is a result", (N1, N2, N8), "last.update({one: line for one, line in ended.items() if line[\"result\"] != \"not_begun\"})", "last.update(ended)"),
    one("RDG-4", "only the last record counts", (N1, N2, N8), "        ended = {line[\"proposal_id\"]: line for line in record.of(\"item_ends\")}\n", "        ended = {line[\"proposal_id\"]: line for line in record.of(\"item_ends\")\n                 if record is records[-1]}\n"),
    one("RDG-5", "what no record names is not said", (N1, N1W, N3, N6, N8), "             \"not_covered\": sorted(set(waited) - set(named))}\n", "             \"not_covered\": []}\n"),
    one("RDG-6", "the decisions are the lines'", (N1, N8), "Counter(decision.values())) if of is None else of,\n", "Counter(decision.values())),\n"),
    one("RDG-7", "any two documents are one", (N4,), "    if any(one != documents[0] for one in documents):\n", "    if False:\n"),
    one("RDG-8", "it always adds up", (N3,), "            if reason else proposals == each == len(waited),\n", "            if reason else True,\n"),
    one("RDG-9", "what waited is not compared", (N3,), "            if reason else proposals == each == len(waited),\n", "            if reason else proposals == each - len(set(waited) - set(named)) + (0 if named else each),\n"),
    one("RDG-10", "without a document anything adds up", (N3,), "            (0, len(waited), len(waited)) == (proposals, each, len(apart[\"not_covered\"]))\n", "            True\n"),
    one("RDG-11", "why there is no document is not said", (N1W,), "            \"without_document\": reason,\n", "            \"without_document\": None,\n"),
    one("RDG-12", "a header without decisions is a document of none", (N5,), "    of = documents[0] if documents else None\n", "    of = documents[0] if documents else {}\n"),
    one("RDG-13", "how the step ended is the first record's", (N1,), "    footer = records[-1].footer\n", "    footer = records[0].footer\n"),
    one("RDG-14", "a stopped step cannot be read", (N6,), "            parts[engagement] = (its[0],)\n", "            pass\n", allowed_errors=("NotOneEngagement",)),
    one("RDG-15", "rows nobody recorded are let through", (N7,), "    if len(there) == 1 and second.proposals:\n", "    if False:\n"),
    one("RDG-16", "every proposal of the first part waited", (N6,), "if p[\"decision\"] == \"HUMAN_APPROVAL\"]\n    return {\"parts\"", "if True]\n    return {\"parts\""),
    one("RDG-17", "a status has no text", (T1,), "    \"cancelled\": \"The task was cancelled.\",\n", "", path=BASE),
    one("RDG-18", "a status text gives advice", (T2,), "\"The task was cancelled.\"", "\"The task was cancelled. Do not plan it again.\"", path=BASE),
    one("RDG-19", "the texts are there without the switch", (T3,), "        if state.ledger_outcomes:                       # D69-APPROVE, plan item 305\n", "        header[\"task_ledger_statuses\"] = LEDGER_STATUSES\n        if state.ledger_outcomes:                       # D69-APPROVE, plan item 305\n", path=BASE),
    one("RDG-20", "the texts are never there", (T3,), "            if state.tasks:                             # plan item 307: of the rows' status\n", "            if False:\n", path=BASE, allowed_errors=("KeyError",)),
    one("RDG-21", "the texts are there with no rows", (T3,), "            if state.tasks:                             # plan item 307: of the rows' status\n", "            if True:\n", path=BASE),
]


if __name__ == "__main__":
    main({entry.id: entry for entry in CATALOGUE})
