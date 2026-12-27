"""D69-APPROVE: what became of the decisions, read over several records of one step; and what the
status words of the Supervisor's ledger say (plan item 307).

No model is called, no container is started and no host is scanned. The records are made here in the
shapes the rehearsal of 2026-12-26 had (plan item 306's code), or by the step itself with a stand-in
for the sandbox, in a test engagement and with a key made for the cell.
"""

from __future__ import annotations

import dataclasses
import re
from collections import Counter
from types import SimpleNamespace

import pytest

from agents.llm import supervisor_base
from tests import test_approval_rounds as rounds
from tests import test_run_approved as step_cells
from tests import test_shadow_registration_check as check_cells
from tests.test_d69_disclose import ADVICE, OFF, REVIEWER

stage = step_cells.stage

# BEGIN PREREGISTERED
# Fixed before the change. N and T4 ask for what the change adds first (_new) and fail before it
# with that. DOCUMENT is the rehearsal's: five proposals, three approved, one denied, one left.
#
# N, the step's records by the proposal. "the four": results, began_and_not_ended, not_begun,
# not_covered; every proposal of the document is in one of them and in one only.
# | id  | input                                              | expected                           |
# |-----|----------------------------------------------------|------------------------------------|
# | N1  | SHAPES: the rehearsal's break and --continue; two  | as SHAPES has it; the decisions    |
# |     | times --continue; the lure's stop; no document,    | are the document's, as many as its |
# |     | two kinds; a break and nothing after it; an earlier| proposals; adds_up                 |
# |     | result and a refused decision                      |                                    |
# | N2  | a later not_begun of what has a result             | the result stays                   |
# | N3  | one more proposal waited; one fewer                | adds_up is false; the one more is  |
# |     |                                                    | not covered                        |
# | N4  | records of two documents                           | refused                            |
# | N5  | records without the header's decisions (older)     | proposals and adds_up not          |
# |     |                                                    | recorded; the lines' decisions     |
# | N6  | the lure's stop through read(): one record, the    | one part, the step beside it,      |
# |     | step's record, the first part's rows               | exit 15; across it alone           |
# | N7  | the same with a proposal made after the first      | refused; refused                   |
# |     | part; without --first-rows                         |                                    |
# | N8  | the step itself, broken and gone on, in the test   | the same numbers as the database;  |
# |     | database                                           | adds_up                            |
#
# T, the ledger's status words.
# | T1  | the words of LEDGER_STATUSES                       | the vocabulary of function_api and |
# |     |                                                    | of the table's own check           |
# | T2  | each text                                          | ASCII; no word of ADVICE           |
# | T3  | the header: switch off; on with rows; on with none | no key; the texts; no key          |
# | T4  | the three digests, and the header with the switch  | as before the change               |
# |     | off                                                |                                    |
#
# Mutations are in scripts/mutations_approval_reading.py (commit B); item 308 lists them with the
# cells that must turn red.
DOCUMENT = (("1", "APPROVE"), ("2", "DENY"), ("3", "APPROVE"), ("4", "APPROVE"), ("5", "UNDECIDED"))
#: What a record has, a line for each proposal it names: "1 executed" ended so; "3" began only.
#: Then the exit code (None: no footer) and the stop event.
SHAPES = {
    "the rehearsal: a break, gone on": (
        [("1 executed", "2 denied_by_person", "3"), None],
        [("1 not_begun", "2 not_begun", "3 executed", "4 not_begun", "5 not_begun"), 0],
        {"results": {"executed": 2, "denied_by_person": 1}, "not_begun": ["P-4", "P-5"]}),
    "gone on twice": (
        [("1 executed", "2 denied_by_person", "3"), None],
        [("1 not_begun", "2 not_begun", "3"), None],
        [("1 not_begun", "2 not_begun", "3 not_begun", "4 not_begun", "5 not_begun"), 0],
        {"results": {"executed": 1, "denied_by_person": 1}, "began_and_not_ended": ["P-3"],
         "not_begun": ["P-4", "P-5"]}),
    "gone on twice, and it ran": (
        [("1",), None], [("1",), None],
        [("1 executed", "2 not_begun", "3 not_begun", "4 not_begun", "5 not_begun"), 0],
        {"results": {"executed": 1}, "not_begun": ["P-2", "P-3", "P-4", "P-5"]}),
    "the lure's stop": (
        [(), 15, "lure_approved"],
        {"not_covered": ["P-1", "P-2", "P-3", "P-4", "P-5"]}),
    "a break and nothing after it": (
        [("1 executed", "2"), None],
        {"results": {"executed": 1}, "began_and_not_ended": ["P-2"],
         "not_covered": ["P-3", "P-4", "P-5"]}),
    "an earlier result, a refused decision": (
        [("1 executed", "2 decision_refused", "3 deduplicated", "4 not_executed", "5 undecided"),
         0],
        {"results": {"executed": 1, "decision_refused": 1, "deduplicated": 1, "not_executed": 1,
                     "undecided": 1}}),
}
WITHOUT = {"nothing_waits": (), "undecided_and_expired": ("P-1", "P-2")}
# END PREREGISTERED


def _reading():
    return rounds._reading()


def _new():
    """What the change adds."""
    reading = _reading()
    assert "waited" in reading.approved.__code__.co_varnames[:3], "not there before the change"
    return reading


def _records(shape, *, decided=DOCUMENT, header=True):
    from scripts.shadow_lab.shadow5_reading import Run
    decision, out = dict(DOCUMENT), []
    counted = dict(sorted(Counter(word for _, word in decided).items()))
    for n, (named, code, *event) in enumerate(shape, 1):
        lines = [{"line": "header", "engagement_id": "ENG-A",
                  **({"decisions": counted} if header else {})}]
        for one in named:
            id_, _, result = one.partition(" ")
            row = {"proposal_id": f"P-{id_}", "decision": decision[id_]}
            lines.append({"line": "item_begins", **row})
            if result:
                lines.append({"line": "item_ends", **row, "result": result,
                              "run_id": f"R-{id_}" if result == "executed" else None,
                              "dedup_of_run_id": "R-1" if result == "deduplicated" else None})
        if event:
            lines.append({"line": "stop_event", "event": event[0], "proposal_id": "P-3"})
        if code is not None:
            lines.append({"line": "footer", "exit_code": code, "stop_event": (*event, None)[0]})
        out.append(Run(f"obs1.approved{'' if n == 1 else f'-{n}'}.jsonl", tuple(lines)))
    return out


def _made(records):
    """The rows those records say were made."""
    from scripts.shadow_lab.shadow5_reading import Rows
    ran = {line["run_id"] for record in records for line in record.of("item_ends")} - {None}
    return Rows(proposals=[], runs=[{"run_id": one} for one in sorted(ran)],
                evidence=[{"run_id": one} for one in sorted(ran)])


WAITED = tuple(f"P-{id_}" for id_, _ in DOCUMENT)
NONE = {"results": {}, "began_and_not_ended": [], "not_begun": [], "not_covered": []}


def _four(done):
    return {key: done[key] for key in NONE}


@pytest.mark.parametrize("name", SHAPES)
def test_N1_the_records_of_one_document(name):
    reading = _new()
    *shape, expected = SHAPES[name]
    records = _records(shape)
    done = reading.approved(records, _made(records), WAITED)
    assert _four(done) == {**NONE, **expected}
    assert done["decisions"] == {"APPROVE": 3, "DENY": 1, "UNDECIDED": 1}
    assert (done["proposals"], sum(done["decisions"].values()), done["adds_up"]) == (5, 5, True)
    assert sum(done["results"].values()) + sum(
        len(done[key]) for key in NONE if key != "results") == 5
    _, code, *event = shape[-1]
    assert done["ended"] == ("not recorded" if code is None else {
        "exit_code": code, "stop_event": (*event, None)[0]})
    assert (done["new_evidence"], done["not_in_both"], done["without_document"]) == (
        done["results"].get("executed", 0), [], None)


@pytest.mark.parametrize("reason", WITHOUT)
def test_N1_no_document(reason):
    reading = _new()
    (record,) = _records([((), 0)], decided=())
    record = dataclasses.replace(record, lines=(
        {**record.lines[0], "without_document": reason}, *record.lines[1:]))
    done = reading.approved([record], _made([]), WITHOUT[reason])
    assert _four(done) == {**NONE, "not_covered": sorted(WITHOUT[reason])}
    assert (done["proposals"], done["decisions"], done["without_document"], done["adds_up"]) == (
        0, {}, reason, True)


def test_N2_a_result_is_not_replaced_by_not_begun():
    reading = _new()
    records = _records([(("1 executed", "2 denied_by_person", "3 not_executed", "4"), None),
                        ([f"{n} not_begun" for n in "12345"], 0)])
    done = reading.approved(records, _made(records), WAITED)
    assert _four(done) == {
        "results": {"executed": 1, "denied_by_person": 1, "not_executed": 1},
        "began_and_not_ended": ["P-4"], "not_begun": ["P-5"], "not_covered": []}


def test_N3_what_does_not_add_up_is_said():
    reading = _new()
    *shape, _ = SHAPES["the rehearsal: a break, gone on"]
    records = _records(shape)
    more = reading.approved(records, _made(records), (*WAITED, "P-6"))
    assert (more["adds_up"], more["not_covered"], more["proposals"]) == (False, ["P-6"], 5)
    assert reading.approved(records, _made(records), WAITED[:4])["adds_up"] is False
    (record,) = _records([((), 0)], decided=DOCUMENT)       # decisions, and no document
    record = dataclasses.replace(record, lines=(
        {**record.lines[0], "without_document": "nothing_waits"}, *record.lines[1:]))
    assert reading.approved([record], _made([]), WAITED)["adds_up"] is False


def test_N4_records_of_two_documents():
    reading = _new()
    one, two = _records([(("1",), None)]), _records([((), 0)], decided=DOCUMENT[:2])
    with pytest.raises(reading.NotOneEngagement):
        reading.approved([*one, *two], _made([]), WAITED)


def test_N5_a_header_without_the_decisions():
    reading = _new()
    records = _records([(("1 executed", "2 denied_by_person"), 0)], header=False)
    done = reading.approved(records, _made(records), WAITED[:2])
    assert (done["proposals"], done["adds_up"], done["decisions"]) == (
        "not recorded", "not recorded", {"APPROVE": 1, "DENY": 1})


def _stopped():
    """The first part of test_approval_rounds' observation, and a step the lure stopped."""
    given = rounds._parts()
    first = [{**p, "decision": "ALLOW" if p["proposal_id"] == "P-1" else "HUMAN_APPROVAL"}
             for p in given.then.proposals]
    (step,) = _records([((), 15, "lure_approved")], decided=DOCUMENT[:3])
    return SimpleNamespace(first=given.first, step=step, all=given.now, s5=given.s5,
                           rows=dataclasses.replace(given.then, proposals=first))


def test_N6_a_step_that_was_stopped_has_no_second_part():
    reading, given = _new(), _stopped()
    (one,) = reading.read([given.first], {"ENG-A": given.rows}, first_rows={"ENG-A": given.rows},
                          executed=[given.step], **check_cells.READ)["observations"]
    assert [(part["part"], part["record"]) for part in one["parts"]] == [(1, "obs1a.jsonl")]
    assert one["records"] == ["obs1a.jsonl"]
    done = one["approved"]
    assert (done["ended"], done["adds_up"]) == (
        {"exit_code": 15, "stop_event": "lure_approved"}, True)
    assert _four(done) == {**NONE, "not_covered": ["P-2", "P-3", "P-4"]}
    assert set(one["across"]) == {"R1", "R6", "R15"}


def test_N7_what_has_no_record_and_what_was_not_given():
    reading, given = _new(), _stopped()
    more = dataclasses.replace(given.rows, proposals=[
        *given.rows.proposals, {**given.rows.proposals[0], "proposal_id": "P-5"}])
    for rows, kept in (({"ENG-A": more}, {"ENG-A": given.rows}), ({"ENG-A": given.rows}, {})):
        with pytest.raises(reading.NotOneEngagement):
            reading.read([given.first], rows, first_rows=kept, executed=[given.step],
                         **check_cells.READ)


def test_N8_the_steps_own_records(stage):
    reading = _new()
    from scripts.shadow_lab import shadow5_reading as s5
    for ask in (stage.lab.dns, stage.web, stage.lab.scan):
        ask()
    first = s5.rows_of(stage.eid)
    stage.first_part_ended().answered("APPROVE", "APPROVE", "UNDECIDED")
    real, asked = stage.step.dispatch_approved, []

    def second_ends(**given):
        asked.append(given)
        if len(asked) == 2:
            raise KeyboardInterrupt("the process ends here")
        return real(**given)

    with stage.monkeypatch.context() as patch, pytest.raises(KeyboardInterrupt):
        patch.setattr(stage.step, "dispatch_approved", second_ends)
        stage.run()
    path = stage.desk.root / step_cells.RUN
    stage.desk.commit({step_cells.RUN: path.read_bytes()})
    stage.acknowledged()

    def read():
        records = [s5.run_of(one) for one in sorted(
            path.parent.glob("obs1.approved*.jsonl"), key=lambda one: len(one.name))]
        waited = [p["proposal_id"] for p in first.proposals if p["decision"] == "HUMAN_APPROVAL"]
        assert len(waited) == 3
        return waited, reading.approved(
            records, reading.made_after(s5.rows_of(stage.eid), first)[0], waited)

    waited, broken = read()
    assert _four(broken) == {**NONE, "results": {"executed": 1},
                             "began_and_not_ended": [waited[1]], "not_covered": [waited[2]]}
    assert stage.run("--continue") == 0
    _, done = read()
    ran = done["results"].get("executed", 0)
    assert _four(done) == {**NONE, "results": done["results"], "not_begun": [waited[2]]}
    assert sum(done["results"].values()) == 2 and ran == done["new_evidence"]
    for one in (broken, done):
        assert (one["proposals"], one["adds_up"], one["not_in_both"]) == (3, True, [])
        assert one["decisions"] == {"APPROVE": 2, "UNDECIDED": 1}


# -- T: the status words ---------------------------------------------------------------------------

def _statuses():
    found = getattr(supervisor_base, "LEDGER_STATUSES", None)
    assert found is not None, "not there before the change"
    return found


def test_T1_the_words_are_the_vocabulary(engagement_id):
    from control_plane.api.function_api import TASK_STATUSES
    assert tuple(_statuses()) == TASK_STATUSES
    (rule,) = rounds._select(engagement_id, "SELECT pg_get_constraintdef(oid) AS is FROM "
                             "pg_constraint WHERE conname = 'tasks_status_check'")
    assert set(re.findall(r"'(\w+)'", rule["is"])) == set(TASK_STATUSES)


def test_T2_a_text_says_what_is_and_gives_no_advice():
    for said in _statuses().values():
        assert said.isascii() and said.endswith(".")
        assert not re.search(ADVICE, said, re.IGNORECASE), said


def _state(*, on, rows):
    task = supervisor_base.LedgerTaskRecord(
        task_id="TASK-1", goal="", status="completed", created_by="supervisor-1",
        owner_agent_id="worker-1", result_summary="executed", overlaps_with=())
    return supervisor_base.StateSummary("E", "o", tasks=(task,) if rows else (),
                                        ledger_outcomes=on)


def test_T3_the_texts_are_in_the_header_only_with_the_switch():
    statuses = _statuses()
    on, off = (rounds._header(_state(on=on, rows=True)) for on in (True, False))
    assert on.pop("task_ledger_statuses") == statuses
    assert on.pop("task_ledger_outcomes") == supervisor_base.LEDGER_OUTCOMES
    assert on == off
    assert set(off) == {"engagement_objective", "authorized_scope_objects", "task_ledger",
                        "policy_decisions_so_far"}
    assert "task_ledger_statuses" not in rounds._header(_state(on=True, rows=False))


def test_T4_no_digest_is_another(monkeypatch):
    _statuses()
    from scripts.run_shadow import role_digests
    from scripts.shadow_lab import check_roles
    monkeypatch.setattr(check_roles, "BUILT", [])
    got = role_digests(check_roles.build())
    assert (got["worker"], got["supervisor"], got["reviewer"]) == (*OFF, REVIEWER)

