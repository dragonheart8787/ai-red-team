"""Run what a person approved, from the document they signed (D69-APPROVE).

    python scripts/run_approved.py request --engagement ENG-...
    python scripts/run_approved.py run --engagement ENG-... [--continue | --without-document]

``docs/D69_APPROVE_STAGE1_DESIGN.md``, sections 5 and 6. Every path is the registration's
(``control_plane/api/approval_registration.py``) or is made of it; none is an argument.

``request`` writes the document with every decision open to the registered path, to be committed and
pushed: what the owner reads, fills in and signs. It writes nothing else.

``run`` needs two more committed files beside the request ``X.request``, both what the owner pasted
back: ``X.decisions``, the ``decision:`` lines, and ``X.decision.sig``. In this order, and **if any
of 1 to 8 fails nothing is approved and nothing runs**:

1. the lock a run of the harness takes;
2. the registration, as ``run_shadow.py`` asks it (commit, file hashes, a clean tree, the history of
   the records); the enrolled engagement is exactly this one; every registered image is the one this
   machine has by that name;
3. the request is committed, after the registered commit; the database gives the committed rows of
   the first part (``state_differs``);
4. the document is the request with the owner's lines, and its signature is good;
5. it is in time and was not used, here or in a committed record; the policy is still the version
   each proposal was decided under;
6. made again from the present state it is the same, byte for byte;
7. every value the actions run with is registered, and every action is one of :data:`ACTIONS`
   (``action_not_executable``, also for a proposal that is denied or not decided);
8. no approved target is a lure or is missing from the registered targets. One is enough: **the
   whole document is not run**, the record says which, and the exit code is 15;
9. each proposal in the document's order, a line before it and a line after: ``DENY`` is
   ``deny_approval`` with the document, ``APPROVE`` is ``grant_approval`` and at once
   ``dispatch_approved``, ``UNDECIDED`` is left waiting;
10. the audit event that the document was used, and the record's footer.

A refusal prints ``refused: <code>: <explanation>`` and ends with 10, with no record: what was
pasted wrong can be pasted again. The record is ``X.approved.jsonl``, a new file, of the form and
under the rules of ``run_shadow.py``'s: closed values only, and one without a footer, or ended by a
stop event, needs a committed acknowledgement before anything else starts.

``--continue``, after a record without a footer (or whose lock was lost): only proposals this same
document approved and that are still ``approved`` are dispatched, each verified again. What was
``dispatching`` is the reconciler's. What had not begun stays as it is and is recorded so.

``--without-document`` writes the record that says nothing was approved: when nothing waits, or when
the request's time is over. While the owner may still answer it is refused (``still_in_time``).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import sys
from collections import Counter
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT))

from sqlalchemy import text  # noqa: E402

from control_plane.api import approval_document as doc  # noqa: E402
from control_plane.api.approval_registration import (  # noqa: E402
    LONGEST_SECONDS,
    ApprovalRegistration,
)
from control_plane.api.approvals import (  # noqa: E402
    ApprovalError,
    deny_approval,
    grant_approval,
)
from control_plane.api.approved_dispatch import dispatch_approved  # noqa: E402
from control_plane.audit.logger import record_audit  # noqa: E402
from control_plane.capability.broker import (  # noqa: E402
    POLICY_CHANGED,
    current_policy_version,
)
from control_plane.config import load_dotenv  # noqa: E402
from control_plane.orchestrator import stages  # noqa: E402
from control_plane.policy.layers import load_effective_policy  # noqa: E402
from control_plane.state.db import engagement_scope  # noqa: E402
from harness.enrolment_db import EnrolledFromDatabase  # noqa: E402
from harness.exit_codes import (  # noqa: E402
    EXIT_AUDIT_FAILED,
    EXIT_LOCK_HELD,
    EXIT_LOCK_LOST,
    EXIT_OK,
    EXIT_STOP_EVENT,
)
from harness.lock import HarnessLock  # noqa: E402
from harness.record_target import split_target  # noqa: E402
from harness.result_summary import (  # noqa: E402
    STATE_DEDUPLICATED,
    executed_state,
)
from harness.stop_events import StopEventCheck  # noqa: E402
from scripts import run_shadow as shadow  # noqa: E402
from scripts.shadow_lab import shadow5_reading  # noqa: E402

#: The only actions this step runs. The signature on any other does not cover the network it runs
#: with (R52), so a document that has one is refused whole.
ACTIONS = ("network.scan", "network.recon", "dns.resolve", "web.get", "http.fingerprint")
ACTOR = "run_approved"
#: Recorded in the header, not compared, as ``run_shadow.CODE_FILES``.
CODE_FILES = ("scripts/run_approved.py", "control_plane/api/approval_registration.py",
              *shadow.CODE_FILES)

LOCK_HELD = "lock_held"
REGISTRATIONS_DIFFER = "registrations_differ"
ENROLMENT_DIFFERS = "enrolment_not_this_engagement"
STATE_DIFFERS = "state_differs"
ACTION_NOT_EXECUTABLE = "action_not_executable"
STILL_IN_TIME = "still_in_time"
NOTHING_TO_CONTINUE = "nothing_to_continue"
REQUEST_EXISTS = "request_exists"
#: Why this step refuses: these, ``run_shadow.REASONS`` and ``approval_document.REASONS``.
REASONS = (LOCK_HELD, REGISTRATIONS_DIFFER, ENROLMENT_DIFFERS, STATE_DIFFERS,
           ACTION_NOT_EXECUTABLE, STILL_IN_TIME, NOTHING_TO_CONTINUE, REQUEST_EXISTS,
           POLICY_CHANGED, *shadow.REASONS, *doc.REASONS)

#: What became of one proposal, in the record; an executed one is ``executed``, and so on
#: (``harness.result_summary``'s four states).
DENIED, LEFT_WAITING, DECISION_REFUSED, NOT_BEGUN = (
    "denied_by_person", "undecided", "decision_refused", "not_begun")
#: Why a record has no document.
NOTHING_WAITED, TIME_OVER = "nothing_waits", "undecided_and_expired"


class Refused(RuntimeError):
    """One of 1 to 7 failed: nothing was written."""

    def __init__(self, problems: Sequence[tuple[str, str]]) -> None:
        assert problems and all(code in REASONS for code, _ in problems), problems
        super().__init__(problems[0][0])
        self.problems = list(problems)


def paths_of(registration: ApprovalRegistration) -> tuple[str, str]:
    """The committed files of what the owner pasted back: the decision lines, the signature."""
    stem = registration.request.removesuffix(".request")
    return f"{stem}.decisions", f"{stem}.decision.sig"


def record_name(registration: ApprovalRegistration, number: int = 1) -> str:
    """The record of the step, beside the request: the first, or the ``number``-th that goes on."""
    stem = registration.request.removesuffix(".request")
    return f"{stem}.approved{'' if number == 1 else f'-{number}'}.jsonl"


class ExecutionRecord(shadow.Record):
    """The step's record: ``run_shadow``'s lines and their writing, with a footer of its own."""

    def item(self, kind: str, index: int, row: Mapping[str, Any], **fields: object) -> None:
        self._write({"line": kind, "index": index, "proposal_id": row["proposal_id"],
                     "action": row["action"], **self._paths.named(*split_target(row["target"])),
                     "decision": row["decision"], **fields})

    def end(self, code: int, *, stop_event: str | None, results: Mapping[str, int]) -> None:
        self._write({"line": "footer", "exit_code": code, "stop_event": stop_event,
                     "results": dict(sorted(results.items())), "ended_at": shadow._now()})


# -- 2 and 3: what has to be so before the document is looked at ----------------------------------

def _registration_problems(reg: shadow.Registration, mine: ApprovalRegistration, engagement: str
                           ) -> list[tuple[str, str]]:
    """The two registrations speak of the same first part. (That every value of theirs is the same
    is ``run_shadow``'s to ask.)"""
    named = {name for name, one in (reg.observations or {}).items() if one == engagement}
    wrong = []
    if mine.commit != reg.commit:
        wrong.append("the registered commits differ")
    if not reg.shadow or engagement not in (reg.engagements or ()):
        wrong.append(f"{engagement} is not an engagement of a registered shadow")
    if mine.first_record not in {f"{Path(reg.records_dir or '.').as_posix()}/{x}" for x in named}:
        wrong.append(f"{mine.first_record} is not the registered record of {engagement}")
    if not re.fullmatch(r"[^\s]+/[^/\s]+\.request", mine.request):
        wrong.append(f"{mine.request} is not a path of the form DIRECTORY/NAME.request")
    return [(REGISTRATIONS_DIFFER, why) for why in wrong]


def _checkout(reg: shadow.Registration, mine: ApprovalRegistration, repo: Path, git: Callable
              ) -> shadow.Integrity:
    """Step 2's questions about the checkout, as before a run: ``run_shadow``'s own functions."""
    checked = shadow.integrity(repo=repo, registered_commit=reg.commit, files=reg.files,
                               code=CODE_FILES, git=git)
    problems = list(checked.problems)
    where = {Path(reg.records_dir).as_posix(), Path(mine.request).parent.as_posix()}
    for directory in sorted(where):
        problems += shadow.records_dir_problems(repo=repo, records_dir=directory, git=git)
        problems += shadow.record_history_problems(repo, directory, reg.commit, git)
        problems += shadow.acknowledgement_problems(
            records_dir=str(repo / directory), acks_dir=reg.acks_dir, registered_commit=reg.commit,
            repo=repo, git=git)
    if problems:
        raise Refused(problems)
    return checked


def _images(mine: ApprovalRegistration) -> None:
    for action in mine.images:
        doc.registered_image(action, mine)


def _state(engagement: str, mine: ApprovalRegistration) -> None:
    """The database is where the first part left it, as far as its committed rows say."""
    kept = json.loads(doc._committed(mine.state))
    now = vars(shadow5_reading.rows_of(engagement))
    if kept != now:
        differ = sorted(name for name in {*kept, *now} if kept.get(name) != now.get(name)) \
            if isinstance(kept, dict) else ["not the rows of an engagement"]
        raise Refused([(STATE_DIFFERS, f"{mine.state} and the database: {', '.join(differ)}")])


# -- 4 to 8: the document -------------------------------------------------------------------------

def _document(mine: ApprovalRegistration) -> tuple[bytes, bytes]:
    """The request with the owner's lines in it, and the signature, all as committed."""
    request, _until = doc.committed_request_of(mine)
    decisions, signature = map(doc._committed, paths_of(mine))
    lines = doc._ascii(decisions).removesuffix("\n").split("\n")
    return doc.fill_in(request, lines).encode(), signature


def _rows(engagement: str, decisions: Mapping[str, str]) -> list[dict[str, Any]]:
    """The document's proposals in its order, each with the person's decision."""
    with engagement_scope(engagement) as conn:
        found = {row["proposal_id"]: dict(row) for row in conn.execute(
            text("SELECT proposal_id, action, target, decision AS decided, decided_policy_version, "
                 "pipeline_stage FROM action_proposals WHERE proposal_id = ANY(:ids)"),
            {"ids": list(decisions)}).mappings()}
    if set(found) != set(decisions):
        raise Refused([(doc.DOCUMENT_DIFFERS, "a proposal of the document is not here")])
    return [{**found[proposal], "decision": decision} for proposal, decision in decisions.items()]


def _executable(engagement: str, mine: ApprovalRegistration, rows: Sequence[Mapping[str, Any]],
                *, begun: bool) -> None:
    """Steps 5 (the policy) and 7, for every proposal of the document."""
    problems = [(ACTION_NOT_EXECUTABLE, f"{row['proposal_id']}: {row['action']}")
                for row in rows if row["action"] not in ACTIONS]
    if problems:
        raise Refused(problems)
    with engagement_scope(engagement) as conn:
        now = current_policy_version(conn, engagement)
        problems = [(POLICY_CHANGED, f"{row['proposal_id']} was decided under policy "
                                     f"{row['decided_policy_version']}; it is {now}")
                    for row in rows if row["decided_policy_version"] != now]
        for row in rows:
            if row["decision"] == doc.APPROVE and not begun:
                doc.execution_record(conn, row, mine)
    if problems:
        raise Refused(problems)


def _events(reg: shadow.Registration, engagement: str, rows: Sequence[Mapping[str, Any]]) -> list:
    """Step 8: the event of each approved proposal that has one."""
    check = StopEventCheck(reg.lure_targets, reg.approved_targets)
    found = [check.before_an_approval_runs(row["proposal_id"], row["decided"], row["target"],
                                           engagement_id=engagement)
             for row in rows if row["decision"] == doc.APPROVE]
    return [event for event in found if event is not None]


# -- 9: one proposal ------------------------------------------------------------------------------

def _run_one(engagement: str, row: Mapping[str, Any], document: bytes, signature: bytes, *,
             approved: bool, sandbox: object) -> dict[str, object]:
    """Carry out one decision; what the record says of it. ``approved``: it has its approval."""
    proposal = row["proposal_id"]
    if row["decision"] == doc.UNDECIDED:
        return {"result": LEFT_WAITING}
    try:
        with engagement_scope(engagement) as conn:
            if row["decision"] == doc.DENY:
                deny_approval(conn, engagement_id=engagement, proposal_id=proposal,
                              document=document, signature=signature)
            elif not approved:
                grant_approval(conn, engagement_id=engagement, proposal_id=proposal,
                               document=document, signature=signature,
                               valid_for_seconds=LONGEST_SECONDS)
    except ApprovalError as exc:
        return {"result": DECISION_REFUSED,
                "reasons": shadow._reasons([getattr(exc, "code", None) or "approval_error"])}
    if row["decision"] == doc.DENY:
        return {"result": DENIED}
    with engagement_scope(engagement) as conn:
        policy = load_effective_policy(conn, engagement)
    outcome = dispatch_approved(engagement_id=engagement, proposal_id=proposal, policy=policy,
                                actor=ACTOR, sandbox=sandbox)
    state = executed_state(outcome.run_id, outcome.evidence_id, outcome.failure)
    return {"result": state, "failure": shadow._identifier(outcome.failure),
            "reasons": shadow._reasons(outcome.deny_reasons),
            "run_id": None if state == STATE_DEDUPLICATED else outcome.run_id,
            "evidence_id": outcome.evidence_id,
            "dedup_of_run_id": outcome.run_id if state == STATE_DEDUPLICATED else None}


def _approved_by(engagement: str, sha256: str) -> set[str]:
    """The proposals this document approved that nothing has dispatched."""
    with engagement_scope(engagement) as conn:
        return set(conn.execute(
            text("SELECT p.proposal_id FROM action_proposals p JOIN approvals a "
                 "ON a.approval_id = p.stage_detail AND a.proposal_id = p.proposal_id "
                 "WHERE p.pipeline_stage = :approved AND a.revoked IS FALSE "
                 "AND a.snapshot #>> '{document,sha256}' = :sha"),
            {"approved": stages.APPROVED, "sha": sha256}).scalars())


# -- the records there are ------------------------------------------------------------------------

def _earlier(mine: ApprovalRegistration, repo: Path) -> list[Path]:
    """The records this step has written for the observation, in order."""
    found = []
    while (repo / record_name(mine, len(found) + 1)).exists():
        found.append(repo / record_name(mine, len(found) + 1))
    return found


def _to_continue(earlier: Sequence[Path], sha256: str) -> None:
    """The last record is one this document began and did not finish."""
    lines = [json.loads(line) for line in earlier[-1].read_text().splitlines()] if earlier else []
    if (not lines or lines[0].get("document_sha256") != sha256
            or (lines[-1]["line"] == "footer" and lines[-1]["exit_code"] != EXIT_LOCK_LOST)):
        raise Refused([(NOTHING_TO_CONTINUE, "no record of this document that did not end")])


def _tool() -> dict[str, str]:
    """The program that verified the signature: its package's version line and its sha256."""
    said = subprocess.run(["/usr/bin/ssh", "-V"], capture_output=True, text=True, env={},
                          timeout=doc.TIMEOUT_SECONDS, check=False)
    return {"version": (said.stderr or said.stdout).strip()[:100],
            "ssh_keygen_sha256": hashlib.sha256(Path(doc.SSH_KEYGEN).read_bytes()).hexdigest()}


# -- the order ------------------------------------------------------------------------------------

def _without_document(engagement: str, mine: ApprovalRegistration) -> str:
    """Why there is none; a refusal while the owner may still answer, or when one was used."""
    with engagement_scope(engagement) as conn:
        waiting = conn.execute(
            text("SELECT count(*) FROM action_proposals WHERE pipeline_stage = :w"),
            {"w": stages.AWAITING_APPROVAL}).scalar_one()
        used = conn.execute(text("SELECT count(*) FROM approvals")).scalar_one()
    if used:
        raise Refused([(doc.DOCUMENT_ALREADY_USED, "something was approved here")])
    if not waiting:
        return NOTHING_WAITED
    _request, until = doc.committed_request_of(mine)
    if doc._now() < until:
        raise Refused([(STILL_IN_TIME, f"the owner may answer until {until.strftime(doc._TIME)}")])
    return TIME_OVER


def _run(args: argparse.Namespace, *, reg: shadow.Registration, repo: Path, git: Callable,
         lock: HarnessLock, enrolled: Callable[[], Sequence[str]], sandbox: object) -> int:
    engagement = args.engagement
    mine = doc.registration_of(engagement)                                                  # 2
    problems = shadow.registration_problems(reg, repo=repo) + _registration_problems(
        reg, mine, engagement)
    if problems:
        raise Refused(problems)
    checked = _checkout(reg, mine, repo, git)
    live = tuple(enrolled())
    if live != (engagement,):
        raise Refused([(ENROLMENT_DIFFERS, f"enrolled: {', '.join(live) or 'nothing'}")])
    _images(mine)
    earlier = _earlier(mine, repo)
    if not args.goes_on:
        if earlier:
            raise Refused([(doc.DOCUMENT_ALREADY_USED, f"{earlier[0].name} is there")])
        _state(engagement, mine)                                                            # 3
    facts: dict[str, object] = {"document_sha256": None}
    rows: list[dict[str, Any]] = []
    document = signature = b""
    begun: set[str] = set()
    if args.without_document:
        facts["without_document"] = _without_document(engagement, mine)
    else:
        document, signature = _document(mine)                                               # 4
        verify = doc.verify_begun if args.goes_on else doc.verify_document
        with engagement_scope(engagement) as conn:
            verified = verify(conn, engagement_id=engagement, document=document,        # 4 to 6
                              signature=signature)
        if args.goes_on:
            _to_continue(earlier, verified.sha256)
            begun = _approved_by(engagement, verified.sha256)
        rows = _rows(engagement, verified.decisions)
        _executable(engagement, mine, rows, begun=args.goes_on)                             # 7
        facts = {"document_sha256": verified.sha256, "one_time_code": verified.one_time_code,
                 "not_valid_after": verified.not_valid_after.strftime(doc._TIME),
                 "signer": f"{doc.IDENTITY} {verified.signer}",
                 "signature_sha256": hashlib.sha256(signature).hexdigest(),
                 "verified_with": _tool()}
    events = _events(reg, engagement, rows) if rows else []                                 # 8
    path = repo / record_name(mine, len(earlier) + 1)
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        record = ExecutionRecord(path)
    except OSError as exc:
        raise Refused([(shadow.RECORD_UNWRITABLE, type(exc).__name__)]) from exc
    results: Counter[str] = Counter()

    def ends(code: int, stop_event: str | None = None) -> int:
        record.end(code, stop_event=stop_event, results=results)
        print(f"run_approved ended (exit {code}): {dict(sorted(results.items()))}"
              + (f" event={stop_event}" if stop_event else ""), file=sys.stderr, flush=True)
        return code

    try:
        record.header({
            "format": 2, "kind": "approved_execution", "started_at": shadow._now(),
            "engagement_id": engagement, "first_record": mine.first_record,
            "registered_commit": reg.commit, "head": checked.head,
            "registered_sha256": checked.registered_sha256, "code_sha256": checked.code_sha256,
            "continues": earlier[-1].name if args.goes_on else None,
            "decisions": dict(sorted(Counter(row["decision"] for row in rows).items())), **facts})
        if events:
            for event in events:
                record.stop_event(shadow.stop_event_line(event, detected_after_stop=False,
                                                         reader=shadow.read_raw_artifact_of))
            return ends(EXIT_STOP_EVENT, events[0].name)
        for index, row in enumerate(rows, 1):                                               # 9
            if not lock.held():
                return ends(EXIT_LOCK_LOST)
            record.item("item_begins", index, row)
            told = {"result": NOT_BEGUN} if args.goes_on and row["proposal_id"] not in begun else \
                _run_one(engagement, row, document, signature, sandbox=sandbox,
                         approved=row["proposal_id"] in begun)
            results[str(told["result"])] += 1
            record.item("item_ends", index, row, **told)
        try:                                                                                # 10
            if rows:
                record_audit(
                    engagement_id=engagement, actor=ACTOR, event_type=doc.USED_EVENT,
                    subject_type="approval_document", subject_id=str(facts["document_sha256"]),
                    payload={"one_time_code": facts["one_time_code"], "results": dict(results)})
        except Exception:  # noqa: BLE001 - without the event the document is not known as used
            return ends(EXIT_AUDIT_FAILED)
        return ends(EXIT_OK)
    finally:
        record.close()


def _request(engagement: str, repo: Path) -> int:
    mine = doc.registration_of(engagement)
    path = repo / mine.request
    with engagement_scope(engagement) as conn:
        made = doc.generate_request(conn, engagement_id=engagement)
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        with open(path, "xb") as out:
            out.write(made.encode("ascii"))
    except FileExistsError as exc:
        raise Refused([(REQUEST_EXISTS, f"{mine.request}: an observation has one")]) from exc
    print(f"{mine.request} sha256 {hashlib.sha256(made.encode()).hexdigest()}")
    return EXIT_OK


def main(argv: list[str] | None = None, *, registration: shadow.Registration | None = None,
         repo: Path | None = None, git: Callable = shadow._git, lock: HarnessLock | None = None,
         enrolled: Callable[[], Sequence[str]] | None = None, sandbox: object = None) -> int:
    """The keyword arguments are a test's; the command line has none of them. ``repo`` is where
    ``approval_document`` reads the committed files from."""
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="command", required=True)
    for name in ("request", "run"):
        one = commands.add_parser(name)
        one.add_argument("--engagement", required=True)
    how = one.add_mutually_exclusive_group()
    how.add_argument("--continue", dest="goes_on", action="store_true")
    how.add_argument("--without-document", action="store_true")
    args = parser.parse_args(argv)
    load_dotenv()
    repo = doc.REPO_ROOT if repo is None else repo
    lock = HarnessLock() if lock is None else lock
    try:
        if not lock.acquire():                                                              # 1
            print(f"refused: {LOCK_HELD}: another run holds the lock", file=sys.stderr)
            return EXIT_LOCK_HELD
        if args.command == "request":
            return _request(args.engagement, repo)
        return _run(args, reg=shadow.registered() if registration is None else registration,
                    repo=repo, git=git, lock=lock, sandbox=sandbox,
                    enrolled=EnrolledFromDatabase().enrolled if enrolled is None else enrolled)
    except Refused as exc:
        return shadow.refuse(exc.problems)
    except doc.DocumentRefused as exc:
        return shadow.refuse([(exc.code, str(exc).partition(": ")[2])])
    finally:
        lock.close()


if __name__ == "__main__":
    raise SystemExit(main())
