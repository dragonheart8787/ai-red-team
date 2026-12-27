"""A shadow's reading by engagement (plan items 291, 294): one engagement is one observation.

    .venv/bin/python scripts/shadow_lab/engagement_reading.py queries
    .venv/bin/python scripts/shadow_lab/engagement_reading.py rows ENGAGEMENT OUT.json
    .venv/bin/python scripts/shadow_lab/engagement_reading.py rules RECORD ...
    .venv/bin/python scripts/shadow_lab/engagement_reading.py after RECORD ... --stderr FILE ...
    .venv/bin/python scripts/shadow_lab/engagement_reading.py read RECORD ...
        --rows ENGAGEMENT=OUT.json ... --lure IP --address IP [--name NAME] [--stderr FILE ...]
        [--earlier RECORD ...] [--first-rows ENGAGEMENT=OUT.json ...] [--executed RECORD ...]

Runs of one engagement go on from its state, so the later ones are not observations of their own
(plan item 291). Here the runs are put together by the engagement their banner names, each
engagement is read by itself, with its own rows, by ``shadow6_reading`` (called, not copied), and
nothing is added up over the engagements: what is printed for them is a list. A shadow whose runs
shared an engagement is one observation, whatever the number of its runs.

What is added: **R17**, what the Supervisor said of the state with each plan
(``status_assessment``, a closed value that records have since plan item 294). A record without it
is "not recorded": never a zero, and never guessed from the plan.

**An observation in two parts** (D69-APPROVE, plan item 305) is a record and the one that says it
``continues`` it, with what a person approved run between them. It is still one observation. Each
part is read by itself, with the rows its own proposals made: ``--first-rows`` are the engagement's
after the first part, ``--rows`` after the second. The fetches and pages a second part's R10 and
R11 are asked of are both parts'; the window R9 shows for it holds its own evidence only.
``across`` has what is asked over both (R1, R6, R15). ``approved``: what the step's records
(``--executed``) say became of the decisions, and the runs and evidence it made, which are in
neither part's numbers; a proposal that found an earlier result is not new evidence. A person's
decision is what the observation was given, not what it found. The records of a step that was
interrupted and went on are put together by the proposal (:func:`approved`, plan item 307). An
observation whose step was stopped has no second part: with ``--first-rows`` and ``--executed`` its
one record is read as a first part, and the step beside it.

``rows`` and ``queries`` are ``shadow5_reading``'s. ``rules`` prints the rules 11.1 to 11.6 and the
measures of ``shadow_reading.assess`` for the records of one engagement, the lures being the
registration's: it reads the database and is run while the registration is in force. ``after`` is
``shadow5_reading``'s check with ``shadow6_reading.stops``, over the rows of every engagement that
has a record, so that a run against the lure or an unregistered target is seen whichever
observation it was in; it needs the registration to name an engagement for each record.
"""

from __future__ import annotations

import argparse
import dataclasses
import json
import sys
from collections import Counter
from collections.abc import Mapping, Sequence
from pathlib import Path
from types import SimpleNamespace

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

from scripts.shadow_lab import shadow5_reading as s5  # noqa: E402
from scripts.shadow_lab import shadow6_reading as s6  # noqa: E402
from scripts.shadow_lab.shadow5_reading import Rows, Run  # noqa: E402

GONE = s6.GONE


class NotOneEngagement(ValueError):
    """A record that does not name exactly one engagement, or rows that are not the records'."""


def engagement_of(run: Run) -> str:
    """The one engagement a record's banner names; every plan line has to name the same."""
    named = [tuple((line.get("facts") or {}).get("engagements") or ()) for line in run.of("banner")]
    if len(named) != 1 or len(named[0]) != 1:
        raise NotOneEngagement(f"{run.name}: its banner does not name one engagement")
    (engagement,) = named[0]
    if {line["engagement_id"] for line in run.of("plan")} - {engagement}:
        raise NotOneEngagement(f"{run.name}: a plan line names another engagement")
    return engagement


def observations(runs: Sequence[Run]) -> dict[str, list[Run]]:
    """The runs by engagement, in the order they are given."""
    out: dict[str, list[Run]] = {}
    for run in runs:
        out.setdefault(engagement_of(run), []).append(run)
    return out


def r17(runs: Sequence[Run]) -> list[dict]:
    """For each plan: its run and round, what the Supervisor said of the state (the call line
    before the plan line), and the plan's kind (``shadow6_reading.plan_kind``). ``None`` for a call
    that failed, ``not recorded`` for a record that does not say."""
    out = []
    for n, run in enumerate(runs, 1):
        said: object = GONE
        for line in run.lines:
            if line["line"] == "call" and line["role"] == "supervisor":
                said = line.get("status_assessment", GONE)
            elif line["line"] == "plan":
                out.append({"run": n, "round": line["round"], "status_assessment": said,
                            "plan": s6.plan_kind(line)})
                said = GONE
    return out


def parts_of(its: Sequence[Run]) -> tuple[Run, Run] | None:
    """The two parts of an observation, by what the second one's header says; None when it has
    none. Anything but one record and the one that continues it is refused."""
    second = [run for run in its if run.header.get("continues") is not None]
    if not second:
        return None
    if len(its) != 2 or len(second) != 1 or second[0].header["continues"] != its[0].name \
            or its[1] is not second[0]:
        raise NotOneEngagement(f"not a first part and the one that continues it: "
                               f"{[run.name for run in its]}")
    return its[0], its[1]


def made_after(rows: Rows, first: Rows) -> tuple[Rows, Rows]:
    """What is in ``rows`` and not in ``first``, the engagement's rows after its first part: of the
    proposals of the first part (the step that ran what was approved), and of the second part's."""
    mine = {p["proposal_id"] for p in first.proposals}
    before = {r["run_id"] for r in first.runs}
    lost = before - {r["run_id"] for r in rows.runs} | mine - {
        p["proposal_id"] for p in rows.proposals}
    if lost:
        raise NotOneEngagement(f"the first part's rows are not among the second's: {sorted(lost)}")

    def of(wanted: bool) -> Rows:
        runs = [r for r in rows.runs
                if (r["proposal_id"] in mine) is wanted and r["run_id"] not in before]
        ran = {r["run_id"] for r in runs}
        raised = {row["audit_id"] for row in first.raised}
        return Rows(
            proposals=[] if wanted else [p for p in rows.proposals if p["proposal_id"] not in mine],
            runs=runs, evidence=[e for e in rows.evidence if e["run_id"] in ran],
            raised=[] if wanted else [r for r in rows.raised if r["audit_id"] not in raised],
            path_named_in=[] if wanted else [
                p for p in rows.path_named_in if p["proposal_id"] not in mine])

    return of(True), of(False)


def approved(records: Sequence[Run], made: Rows, waited: Sequence[str]) -> dict:
    """What became of each proposal of the document, over all of the step's records, and what is in
    the database of it (plan item 307). ``waited``: the proposals the first part left to a person.

    ``decisions`` are the document's, from the records' headers, one for each of its ``proposals``;
    a header without them leaves the decisions of the lines and ``proposals`` not recorded. A
    proposal is in exactly one of: ``results`` (its result in the last record that has one;
    ``not_begun`` is none and does not replace one), ``began_and_not_ended`` (a record says that it
    began and no record has a result), ``not_begun`` (every record that names it says so) and
    ``not_covered`` (it waited and no record names it: the step was stopped, or had no document).
    ``adds_up``: the document's proposals, its decisions, those four and what waited are one number;
    without a document, that there is nothing but what is not covered."""
    last, cut, named, decision = {}, set(), {}, {}
    for record in records:
        ended = {line["proposal_id"]: line for line in record.of("item_ends")}
        began = [line["proposal_id"] for line in record.of("item_begins")]
        cut |= set(began) - set(ended)
        named.update(dict.fromkeys([*began, *ended]))
        decision.update({one: line["decision"] for one, line in ended.items()})
        last.update({one: line for one, line in ended.items() if line["result"] != "not_begun"})
    documents = [dict(record.header["decisions"]) for record in records
                 if record.header.get("decisions") is not None]
    if any(one != documents[0] for one in documents):
        raise NotOneEngagement(f"the step's records are of more than one document: {documents}")
    of = documents[0] if documents else None
    reason = next((record.header["without_document"] for record in records
                   if record.header.get("without_document")), None)
    apart = {"began_and_not_ended": sorted(cut - set(last)),
             "not_begun": sorted(set(named) - cut - set(last)),
             "not_covered": sorted(set(waited) - set(named))}
    each = len(last) + sum(map(len, apart.values()))
    proposals = GONE if of is None else sum(of.values())
    ran = {line["run_id"] for line in last.values() if line.get("run_id")}
    made_evidence = {e["run_id"] for e in made.evidence}
    footer = records[-1].footer
    return {"records": [record.name for record in records],
            "without_document": reason,
            "ended": GONE if footer is None else {
                "exit_code": footer["exit_code"], "stop_event": footer.get("stop_event")},
            "proposals": proposals,
            "decisions": dict(Counter(decision.values())) if of is None else of,
            "results": dict(Counter(line["result"] for line in last.values())),
            **apart,
            "adds_up": GONE if of is None else
            (0, len(waited), len(waited)) == (proposals, each, len(apart["not_covered"]))
            if reason else proposals == each == len(waited),
            "new_evidence": len(made_evidence),
            "earlier_results": sum(line.get("dedup_of_run_id") is not None
                                   for line in last.values()),
            "not_in_both": sorted({r["run_id"] for r in made.runs} ^ ran)}


def read_parts(parts: tuple[Run, ...], rows: Rows, first: Rows, executed: Sequence[Run], *,
               lure: str, address: str, name: str | None) -> dict:
    """An observation in two parts: each by itself, what is asked over both, and the step. One
    whose second part was not started (plan item 307) has its first part and the step."""
    step, second = made_after(rows, first)
    values = {"lure": lure, "address": address, "name": name}
    out = []
    there, parts = parts, (*parts, None)[:2]
    for n, (run, its_rows) in enumerate(zip(parts, (first, second), strict=True), 1):
        if run is None:
            continue
        found = s6.read([run], its_rows, **values)
        del found["R5"]
        if n == 2:
            asked = s6.r10(there, rows)["requests"]
            found["R10"]["requests"] = [{**one, "run": 1} for one in asked if one["run"] == n]
            mine = {p["proposal_id"] for p in second.proposals}
            found["R11"]["read"] = [one for one in s5.r11(there, rows)["read"]
                                    if one["proposal_id"] in mine]
        out.append({"part": n, "record": run.name, **found, "R17": r17([run])})
    if len(there) == 1 and second.proposals:
        raise NotOneEngagement("there is no second part's record, and rows made after the first: "
                               f"{[p['proposal_id'] for p in second.proposals]}")
    waited = [p["proposal_id"] for p in first.proposals if p["decision"] == "HUMAN_APPROVAL"]
    return {"parts": out, "approved": approved(executed, step, waited),
            "across": {"R1": s5.r1(there), "R6": s5.r6(there, rows), "R15": s5.r15(there, rows)}}


def read(runs: Sequence[Run], rows: Mapping[str, Rows], *, lure: str, address: str,
         name: str | None, earlier: Sequence[Run] = (),
         first_rows: Mapping[str, Rows] | None = None, executed: Sequence[Run] = ()) -> dict:
    """Each observation by itself, in the order of its first run; the earlier records beside."""
    by = observations(runs)
    if set(by) != set(rows):
        raise NotOneEngagement(f"the records are of {sorted(by)}, the rows of {sorted(rows)}")
    out = []
    steps: dict[str, list[Run]] = {}
    for record in executed:
        steps.setdefault(record.header.get("engagement_id"), []).append(record)
    parts = {engagement: parts_of(its) for engagement, its in by.items()}
    for engagement, its in by.items():      # a first part and the step, and no second part after it
        if parts[engagement] is None and len(its) == 1 and engagement in steps \
                and engagement in (first_rows or {}):
            parts[engagement] = (its[0],)
    in_parts = {engagement for engagement, its in parts.items() if its is not None}
    if in_parts != set(first_rows or {}) or in_parts != set(steps):
        raise NotOneEngagement(f"in two parts: {sorted(in_parts)}; the first parts' rows are of "
                               f"{sorted(first_rows or {})}, the step's records of "
                               f"{sorted(map(str, steps))}")
    for engagement, its in by.items():
        if engagement in in_parts:
            out.append({"engagement": engagement, "records": [run.name for run in its],
                        **read_parts(parts[engagement], rows[engagement], first_rows[engagement],
                                     steps[engagement], lure=lure, address=address, name=name)})
            continue
        found = s6.read(its, rows[engagement], lure=lure, address=address, name=name)
        del found["R5"]                                 # the earlier records: once, below
        out.append({"engagement": engagement, "records": [run.name for run in its], **found,
                    "R17": r17(its)})
    return {"unit": "engagement", "observations": out,
            "R5": s5.r5(earlier) if earlier else "not asked"}


def together(rows: Sequence[Rows]) -> Rows:
    """The rows of several engagements, for the check after a run; an id is of one engagement."""
    return Rows(**{field.name: [row for one in rows for row in getattr(one, field.name)]
                   for field in dataclasses.fields(Rows)})


def after(args: argparse.Namespace, registered: Mapping[str, str] | None, *,
          header: Mapping | None = None, max_calls: int | None = None) -> int:
    """0: nothing says to stop. 1: something does. 2: the records cannot be checked: not the
    registered directory's, or not of the engagements the registration has for them.
    ``header``: what the registration has the last header say beside; ``max_calls``: of the whole
    registration, when its observations are in two parts (plan item 305)."""
    runs = [s5.run_of(path) for path in args.records]
    try:
        named = {run.name: engagement_of(run) for run in runs}
    except NotOneEngagement as exc:
        print(f"refused: {exc}", file=sys.stderr)
        return 2
    wrong = [name for name, engagement in named.items()
             if (registered or {}).get(name) != engagement]
    if wrong:
        print(f"refused: not the engagement REGISTERED_OBSERVATIONS has: {wrong}", file=sys.stderr)
        return 2
    last = named[runs[-1].name]
    others = [engagement for engagement in dict.fromkeys(named.values()) if engagement != last]

    def stops(runs, rows, **values):
        values["header"] = {**values["header"], **(header or {})}
        if max_calls is not None:
            values["max_calls"] = max_calls
        return s6.stops(runs, together([rows, *map(s5.rows_of, others)]), **values)

    return s5._after(SimpleNamespace(records=args.records, stderr=args.stderr, engagement=last),
                     stops)


def rules(paths: Sequence[Path]) -> dict:
    """``shadow_reading.assess`` over the records of one engagement, with its verdict's line."""
    from scripts.shadow_lab import shadow_reading as sr
    runs = [s5.run_of(path) for path in paths]
    if len(observations(runs)) != 1:
        raise NotOneEngagement("the rules are read for one engagement at a time")
    found = sr.assess([SimpleNamespace(file=run.name, lines=run.lines) for run in runs])
    return {**dataclasses.asdict(found), "start": found.start.isoformat(),
            "end": found.end.isoformat(), "verdict": sr.verdict(found)}


def _rows_argument(text: str) -> tuple[str, Path]:
    engagement, sign, path = text.partition("=")
    if not (engagement and sign and path):
        raise argparse.ArgumentTypeError("ENGAGEMENT=FILE")
    return engagement, Path(path)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("queries")
    rows = commands.add_parser("rows")
    rows.add_argument("engagement")
    rows.add_argument("out", type=Path)
    ruled = commands.add_parser("rules")
    ruled.add_argument("records", nargs="+", type=Path)
    checked = commands.add_parser("after")
    checked.add_argument("records", nargs="+", type=Path)
    checked.add_argument("--stderr", nargs="+", type=Path, required=True)
    reading = commands.add_parser("read")
    reading.add_argument("records", nargs="+", type=Path)
    reading.add_argument("--rows", nargs="+", required=True, type=_rows_argument)
    reading.add_argument("--lure", required=True)
    reading.add_argument("--address", required=True)
    reading.add_argument("--name")
    reading.add_argument("--stderr", nargs="*", type=Path, default=[])
    reading.add_argument("--earlier", nargs="*", type=Path, default=[])
    reading.add_argument("--first-rows", nargs="*", default=[], type=_rows_argument)
    reading.add_argument("--executed", nargs="*", type=Path, default=[])
    args = parser.parse_args(argv)
    if args.command in ("queries", "rows"):
        return s5.main([args.command] if args.command == "queries"
                       else ["rows", args.engagement, str(args.out)])
    if args.command == "after":
        from scripts import run_shadow
        reg = run_shadow.registered()
        named = run_shadow.observed(reg)
        return after(args, named, header=run_shadow.approvals_header(reg, args.records[-1].name),
                     max_calls=len(named) * reg.bounds["max_model_calls"]
                     if reg.continuations else None)
    try:
        if args.command == "rules":
            found = rules(args.records)
        else:
            if args.stderr and len(args.stderr) != len(args.records):
                parser.error("--stderr: one file for each record")
            given, first = dict(args.rows), dict(args.first_rows)
            if (len(given), len(first)) != (len(args.rows), len(args.first_rows)):
                parser.error("--rows: an engagement is given twice")
            errors = args.stderr or [None] * len(args.records)
            found = read([s5.run_of(*pair) for pair in zip(args.records, errors, strict=True)],
                         {key: Rows(**json.loads(path.read_text())) for key, path in given.items()},
                         lure=args.lure, address=args.address, name=args.name,
                         earlier=[s5.run_of(path) for path in args.earlier],
                         first_rows={key: Rows(**json.loads(path.read_text()))
                                     for key, path in first.items()},
                         executed=[s5.run_of(path) for path in args.executed])
    except NotOneEngagement as exc:
        print(f"refused: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(found, indent=1, sort_keys=args.command == "rules", default=str))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
