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
from control_plane.state.db import engagement_scope
from harness.result_summary import is_valid_summary

#: The most tasks a ledger holds; one more is refused.
LEDGER_LIMIT = 200

#: Makes the transaction read-only (as ``tests/enrolment_guard.py`` does for R36).
READ_ONLY_SQL = "SELECT set_config('transaction_read_only', 'on', true)"

#: What a decision reason must look like to be kept (``scripts/run_shadow.REASON_PATTERN``'s rule).
REASON_PATTERN = re.compile(r"^[a-z][a-z0-9_]{0,63}$")
OTHER = "other"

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

_DECISIONS_SQL = """
    SELECT p.task_id, p.action, p.target -> 'logical_identity' ->> 'value' AS target_value,
           p.decision, p.decision_reasons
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


def _summary(value: object) -> str:
    return value if is_valid_summary(value) else OTHER


def _reason(value: object) -> str:
    return value if isinstance(value, str) and REASON_PATTERN.fullmatch(value) else OTHER


def read_task_ledger(conn: Connection) -> TaskLedger:
    """The ledger of the engagement ``conn`` is bound to, read in a read-only transaction."""
    conn.execute(text(READ_ONLY_SQL))
    rows = conn.execute(text(_TASKS_SQL), {"limit": LEDGER_LIMIT + 1}).mappings().all()
    if len(rows) > LEDGER_LIMIT:
        raise TaskLedgerNotReadable(f"more than {LEDGER_LIMIT} tasks for the ledger")
    tasks = tuple(
        LedgerTaskRecord(task_id=row["task_id"], goal="", status=row["status"],
                         created_by=row["created_by"], owner_agent_id=row["owner_agent_id"],
                         result_summary=_summary(row["result_summary"]),
                         overlaps_with=tuple(row["overlaps_with"] or ()))
        for row in rows)
    decided = conn.execute(text(_DECISIONS_SQL),
                           {"ids": [t.task_id for t in tasks]}).mappings().all()
    decisions = tuple(
        DecisionRecord(action=row["action"], target_value=row["target_value"] or "",
                       decision=row["decision"],
                       reasons=tuple(_reason(r) for r in (row["decision_reasons"] or ())),
                       task_id=row["task_id"])
        for row in decided)
    return TaskLedger(tasks=tasks, decisions=decisions)


def ledger_of(engagement_id: str) -> TaskLedger:
    """:func:`read_task_ledger` on a connection of its own, bound to ``engagement_id``."""
    with engagement_scope(engagement_id) as conn:
        return read_task_ledger(conn)
