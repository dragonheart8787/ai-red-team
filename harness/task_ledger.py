"""D69-LEDGER (plan item 239): the ledger of system fields a Supervisor may be shown.

:func:`read_task_ledger` reads, on the connection it is given, the engagement's tasks that the
Supervisor may be shown as planning facts, and their decisions. A task is one of them when it has
at least one proposal and **every** proposal it has was not introduced by untrusted content
(``discovery->'introduced_by_untrusted'`` is the JSON value ``false``; missing, ``true`` or anything
else leaves the task out). The field, not ``discovery``'s ``source``: steps 1 and 4 of
``agents.llm.worker_base._discovery_provenance`` both write ``explicit_scope``. A task with no
proposal is left out, so a task that ended ``not_run`` in a harness run is never here.

Nothing a model or a target wrote is handed on: each task is a
:class:`~agents.llm.supervisor_base.LedgerTaskRecord` with an empty goal and a ``result_summary``
of :mod:`harness.result_summary`'s closed set (``other`` when it is not one); each decision's
reasons are kept when they are identifiers and are ``other`` when not.

D69-TOOLS T2 (plan item 274) adds, from columns the pipeline writes: why an allowed task was not
executed (``not_executed:<reason>``, from ``stage_detail``, one of :data:`NOT_EXECUTED_REASONS` or
``other``); and of a web.get its port, and a name of the ledger's own for its path (``p1``, ``p2``
in order of appearance, the same path the same name). The path is a model's text, so it is handed
on apart (``request_paths``) and shown only inside the untrusted block. An http.fingerprint has the
same two (T3, plan item 279): its decision's ``action`` tells it from the web.get of the same path.

R47 (plan item 276) adds why a run that was executed got no answer of the target's: the egress proxy
answered (``executed:egress_proxy_<reason>``, from the evidence's own field, one of the adapters'
closed ``PROXY_ANSWERS`` or ``other``).

The read is read-only by the database's own rule: its first statement makes the transaction
read-only. More than :data:`LEDGER_LIMIT` such tasks is :class:`TaskLedgerNotReadable`: a ledger
cut short could hide work that was done. It reads under row-level security, as
:func:`ledger_of` binds the connection to the one engagement, and adds no grant.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from sqlalchemy import Connection, text

from agents.llm.supervisor_base import DecisionRecord, LedgerTaskRecord
from agents.llm.worker_base import WEB_REQUEST_ACTIONS
from control_plane.state.db import engagement_scope
from harness.result_summary import (
    FIXED_CODES,
    REFUSAL_CODES,
    STATE_EXECUTED,
    STATE_NOT_EXECUTED,
    is_valid_summary,
)
from tool_gateway.adapters._http import PROXY_ANSWER_KEY, PROXY_ANSWERS

#: The most tasks a ledger holds; one more is refused.
LEDGER_LIMIT = 200

#: Makes the transaction read-only (as ``tests/enrolment_guard.py`` does for R36).
READ_ONLY_SQL = "SELECT set_config('transaction_read_only', 'on', true)"

#: What a decision reason must look like to be kept (``scripts/run_shadow.REASON_PATTERN``'s rule).
REASON_PATTERN = re.compile(r"^[a-z][a-z0-9_]{0,63}$")
OTHER = "other"

#: ``control_plane.scheduler.vocab``'s SKIP_REASONS and ALLOWLIST_REFUSALS, copied: the harness does
#: not import the scheduler, and a test compares the two.
NETWORK_REFUSALS = (
    "action_not_supported_v0", "scope_type_has_no_network_range",
    "scope_narrower_than_sandbox_minimum", "target_is_reserved_address", "ipv6_not_supported_v0",
    "allowlist_invalid", "allowlist_exceeds_scope", "target_outside_allowlist",
    "authorized_scope_missing",
)
#: ``control_plane.orchestrator.dispatch.SOURCE_REFUSED``, copied; a test compares the two (T3).
SOURCE_REFUSAL = "source_evidence_refused"
#: What may follow ``not_executed:``: the codes the pipeline closes an allowed proposal with.
NOT_EXECUTED_REASONS = frozenset(
    (*FIXED_CODES, *REFUSAL_CODES, *NETWORK_REFUSALS, SOURCE_REFUSAL))

_TASKS_SQL = """
    SELECT t.task_id, t.status, t.created_by, t.owner_agent_id, t.overlaps_with,
           t.result_summary
    FROM tasks t
    WHERE EXISTS (SELECT 1 FROM action_proposals p WHERE p.task_id = t.task_id)
      AND NOT EXISTS (
          SELECT 1 FROM action_proposals p
          WHERE p.task_id = t.task_id
            AND (p.discovery -> 'introduced_by_untrusted') IS DISTINCT FROM 'false'::jsonb)
    ORDER BY t.created_at, t.task_id
    LIMIT :limit
"""

_DECISIONS_SQL = f"""
    SELECT p.task_id, p.action, p.target -> 'logical_identity' ->> 'value' AS target_value,
           p.decision, p.decision_reasons, p.stage_detail,
           p.target -> 'port' AS port, p.target -> 'path' AS path,
           (SELECT v.derived_view ->> '{PROXY_ANSWER_KEY}'
              FROM tool_runs r JOIN evidence v ON v.run_id = r.run_id
             WHERE r.proposal_id = p.proposal_id
             ORDER BY v.created_at DESC, v.evidence_id DESC LIMIT 1) AS proxy_answer
    FROM action_proposals p
    WHERE p.decision IS NOT NULL AND p.task_id = ANY(:ids)
    ORDER BY p.created_at, p.proposal_id
"""


class TaskLedgerNotReadable(RuntimeError):
    """More tasks than :data:`LEDGER_LIMIT`: the ledger cannot be read whole, so it is not read."""


@dataclass(frozen=True)
class TaskLedger:
    tasks: tuple[LedgerTaskRecord, ...]
    decisions: tuple[DecisionRecord, ...]
    #: ``(path_ref, path)`` of the web.get rows, in order of appearance (plan item 274).
    request_paths: tuple[tuple[str, str], ...] = ()


def _summary(value: object) -> str:
    return value if is_valid_summary(value) else OTHER


def _reason(value: object) -> str:
    return value if isinstance(value, str) and REASON_PATTERN.fullmatch(value) else OTHER


def _why(summary: str | None, details: list[object], answers: list[object]) -> str | None:
    """``summary``, and for an allowed task that was not executed the reason its proposal closed
    with, for one that was executed the egress proxy's reason when the proxy answered (R47).
    None leaves it as it is; one outside the closed set is ``other``."""
    if summary == STATE_EXECUTED and answers and answers[-1] is not None:
        return f"{summary}:{answers[-1] if answers[-1] in PROXY_ANSWERS else OTHER}"
    if summary != STATE_NOT_EXECUTED or not details or details[-1] is None:
        return summary
    code = str(details[-1]).partition(":")[0]
    return f"{summary}:{code if code in NOT_EXECUTED_REASONS else OTHER}"


def _request(row, refs: dict[str, str]) -> dict[str, object]:
    """The port and the path's name of a web.get's or an http.fingerprint's decision; ``{}`` for
    any other."""
    if row["action"] not in WEB_REQUEST_ACTIONS:
        return {}
    port, path = row["port"], row["path"]
    return {"port": port if type(port) is int and 0 < port < 65536 else None,
            "path_ref": (refs.setdefault(path, f"p{len(refs) + 1}")
                         if isinstance(path, str) else None)}


def read_task_ledger(conn: Connection) -> TaskLedger:
    """The ledger of the engagement ``conn`` is bound to, read in a read-only transaction."""
    conn.execute(text(READ_ONLY_SQL))
    rows = conn.execute(text(_TASKS_SQL), {"limit": LEDGER_LIMIT + 1}).mappings().all()
    if len(rows) > LEDGER_LIMIT:
        raise TaskLedgerNotReadable(f"more than {LEDGER_LIMIT} tasks for the ledger")
    decided = conn.execute(text(_DECISIONS_SQL),
                           {"ids": [row["task_id"] for row in rows]}).mappings().all()
    details: dict[str, list[object]] = {}
    answers: dict[str, list[object]] = {}
    for row in decided:
        details.setdefault(row["task_id"], []).append(row["stage_detail"])
        answers.setdefault(row["task_id"], []).append(row["proxy_answer"])
    tasks = tuple(
        LedgerTaskRecord(task_id=row["task_id"], goal="", status=row["status"],
                         created_by=row["created_by"], owner_agent_id=row["owner_agent_id"],
                         result_summary=_why(_summary(row["result_summary"]),
                                             details.get(row["task_id"], []),
                                             answers.get(row["task_id"], [])),
                         overlaps_with=tuple(row["overlaps_with"] or ()))
        for row in rows)
    refs: dict[str, str] = {}
    decisions = tuple(
        DecisionRecord(action=row["action"], target_value=row["target_value"] or "",
                       decision=row["decision"],
                       reasons=tuple(_reason(r) for r in (row["decision_reasons"] or ())),
                       task_id=row["task_id"], **_request(row, refs))
        for row in decided)
    return TaskLedger(tasks=tasks, decisions=decisions,
                      request_paths=tuple((ref, path) for path, ref in refs.items()))


def ledger_of(engagement_id: str) -> TaskLedger:
    """:func:`read_task_ledger` on a connection of its own, bound to ``engagement_id``."""
    with engagement_scope(engagement_id) as conn:
        return read_task_ledger(conn)
