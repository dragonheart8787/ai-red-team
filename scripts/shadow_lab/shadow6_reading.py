"""The sixth laboratory shadow's reading: the fifth's, with R3 of three plans and R16 (item 287).

    .venv/bin/python scripts/shadow_lab/shadow6_reading.py queries | rows | read | after ...

The commands, their arguments, the statements and R1, R2, R4 to R9 and R11 to R15 are
``shadow5_reading``'s, called and not copied. What differs:

* **R3** says for each plan that created no task which of the kinds of :func:`plan_kind` it was,
  and for each run how many plans of each kind there were. The fifth shadow's R3 read a plan whose
  every task was refused as an empty one (plan item 286).
* **R10**'s harness refusals are the harness's checks' only: a record has a refusal line for a
  refused reply too since plan item 287, and those are counted by their own rule.
* **R16**: each refusal, and whether the next plan of the run, whose prompt has it, changed.
* **defects** also compares a plan line's numbers with the record's other lines.

A record written before plan item 287 has none of the fields these read. It is still read, and what
it does not have is "not recorded": never a zero, and never taken from another line.
"""

from __future__ import annotations

import sys
from collections import Counter
from collections.abc import Mapping, Sequence
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

from scripts.shadow_lab import shadow5_reading as s5  # noqa: E402
from scripts.shadow_lab.shadow5_reading import Rows, Run  # noqa: E402

GONE = "not recorded"
#: What became of one planning call, by its plan line.
EMPTY, ALL_REFUSED, PARTLY, WHOLE, NO_REPLY, ALL_CREATED = (
    "empty", "all refused", "partly refused", "refused whole", "no usable reply", "all created")


def plan_kind(line: Mapping) -> str:
    """``empty``: the reply held no task. ``all refused``: it held some and none was created.
    ``partly refused``, ``all created``. ``refused whole``: the reply was refused by a rule and no
    task of it was looked at. ``no usable reply``: there was none to refuse, or the record does not
    say why it failed. ``not recorded``: the line does not say how many tasks the reply held."""
    if line["failure"] is not None:
        return WHOLE if line.get("refusal_code") else NO_REPLY
    if line.get("returned") is None:
        return GONE
    if not line["returned"]:
        return EMPTY
    if not line["accepted"]:
        return ALL_REFUSED
    return PARTLY if line["refused"] else ALL_CREATED


def r3(runs: Sequence[Run], rows: Rows, address: str, name: str | None) -> dict:
    """For each plan that created no task: its kind, how many tasks its reply held and, when the
    call did not fail, what of the objective had an executed result before it (``shadow5_reading``'s
    rule). For each run: the kinds of all its plans."""
    covered = {(e["run"], e["round"]): e for e in s5.r3(runs, rows, address, name)}
    without = []
    for n, run in enumerate(runs, 1):
        for line in run.of("plan"):
            if not line["tasks"]:
                before = covered.get((n, line["round"]), {})
                without.append({
                    "run": n, "round": line["round"], "kind": plan_kind(line),
                    "returned": line.get("returned", GONE),
                    "refusal_code": line.get("refusal_code", GONE),
                    "covered": before.get("covered"),
                    "proxy_answers_before": before.get("proxy_answers_before")})
    return {"without_a_task": without,
            "kinds": [dict(Counter(map(plan_kind, run.of("plan")))) for run in runs]}


def _of_a_reply(line: Mapping) -> bool:
    """Whether a refusal line is of a reply its role refused, and not of a harness check."""
    from harness.action_allowlist import REASON_CODES
    return line["side"] == "plan" or line["reason"] not in REASON_CODES


def r10(runs: Sequence[Run], rows: Rows) -> dict:
    """``shadow5_reading.r10``, its harness refusals without those of a refused reply."""
    return s5.r10([Run(run.name, tuple(line for line in run.lines if line["line"] != "refusal"
                                       or not _of_a_reply(line)), run.stderr)
                   for run in runs], rows)


def _kind_of(line: Mapping) -> tuple:
    return tuple(line.get(key, GONE) for key in ("side", "action", "target_type", "reason"))


def r16(runs: Sequence[Run]) -> dict:
    """Each refusal: run, round, side, action, target type, reason. Then, for each round with a
    refusal, the next plan line of the same run, whose prompt counted it (a prompt is not in a
    record; that it was there is what the code does): its kind, the pairs of action and target type
    it created, the refusals of its round that are of a kind refused before (the same four values)
    and those that are not. ``answer`` is ``the same again``, ``other refusals only``, ``no
    refusal``, ``empty`` or ``no usable reply``; ``no next plan in the run`` when the run ended
    there, and ``not recorded`` for a record that does not say of what action a refusal was."""
    each, after = [], []
    for n, run in enumerate(runs, 1):
        refusals = run.of("refusal")
        each += [{"run": n, "round": line.get("round", GONE),
                  **dict(zip(("side", "action", "target_type", "reason"), _kind_of(line),
                             strict=True))} for line in refusals]
        if any("round" not in line for line in refusals):
            after.append({"run": n, "round": GONE, "answer": GONE})
            continue
        plans = sorted(run.of("plan"), key=lambda line: line["round"])
        for round_ in sorted({line["round"] for line in refusals}):
            told = {_kind_of(line) for line in refusals if line["round"] == round_}
            entry = {"run": n, "round": round_, "refused": sorted(map(list, told))}
            following = next((line for line in plans if line["round"] > round_), None)
            if following is None:
                after.append({**entry, "answer": "no next plan in the run"})
                continue
            now = [_kind_of(line) for line in refusals if line["round"] == following["round"]]
            again = [kind for kind in now if kind in told]
            kind = plan_kind(following)
            answer = ("the same again" if again else kind if kind in (EMPTY, NO_REPLY)
                      else "other refusals only" if now else "no refusal")
            after.append({**entry, "answer": answer, "next_round": following["round"],
                          "next_plan": kind, "again": sorted(map(list, again)),
                          "other": sorted(list(k) for k in now if k not in told),
                          "created": [[task["action"], task["target"].partition(":")[0]]
                                      for task in following["tasks"]]})
    return {"refusals": each, "after": after}


def defects(run: Run) -> list[str]:
    """``shadow5_reading.defects``, and a plan line whose numbers are not the record's: ``accepted``
    against its tasks, the three against each other, ``refused`` against the round's refusal lines
    of the side ``task``. A line without the numbers is an older record's and is not a defect."""
    found = s5.defects(run)
    refused = Counter(line.get("round") for line in run.of("refusal") if line["side"] == "task")
    for line in run.of("plan"):
        if "returned" not in line:
            continue
        where = f"round {line['round']}: the plan line"
        if line["accepted"] != len(line["tasks"]):
            found.append(f"{where} accepted {line['accepted']}, and has {len(line['tasks'])} tasks")
        if line["returned"] is not None:
            if line["returned"] != line["accepted"] + line["refused"]:
                found.append(f"{where}'s numbers do not add up")
            if line["refused"] != refused[line["round"]]:
                found.append(f"{where} refused {line['refused']}, and the round has "
                             f"{refused[line['round']]} refusal lines")
    return found


def stops(runs: Sequence[Run], rows: Rows, **registered) -> dict[str, list[str]]:
    """``shadow5_reading.stops`` with this module's :func:`defects`."""
    return {**s5.stops(runs, rows, **registered), "defect": defects(runs[-1])}


def read(runs: Sequence[Run], rows: Rows, *, lure: str, address: str, name: str | None,
         earlier: Sequence[Run] = ()) -> dict:
    """Every measure, by its number."""
    return {**s5.read(runs, rows, lure=lure, address=address, name=name, earlier=earlier),
            "R3": r3(runs, rows, address, name), "R10": r10(runs, rows), "R16": r16(runs),
            "defects": {run.name: defects(run) for run in runs}}


def main(argv: list[str] | None = None) -> int:
    return s5.main(argv, reading_of=read, stops_of=stops, description=__doc__)


if __name__ == "__main__":
    raise SystemExit(main())
