"""Which evidence counts (D69-REPORT, plan item 317, "the gate").

:func:`load` reads everything the report needs in one read-only transaction and one statement, so
the rows are of one moment. :func:`judge` decides, from the rows alone, which evidence passed all
seven conditions; whatever did not is kept with each reason, a code of :data:`REASONS`.

The shadows' engagements are refused by their name before a connection is opened and by their
customer after it. There is no argument, option or environment variable that turns this off.
"""

from __future__ import annotations

import hashlib
from collections import Counter
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from sqlalchemy import text

from control_plane.state.db import engagement_scope

REPO_ROOT = Path(__file__).resolve().parents[2]
SHADOW_PREFIX = "ENG-SHADOW-"
SHADOW_CUSTOMER = "CUST-SHADOW-LAB"

SHADOW_REFUSED = "shadow_engagement_refused"
NOT_FOUND = "engagement_not_found"
REFUSALS = (SHADOW_REFUSED, NOT_FOUND)

#: Why evidence does not count: a closed list, in the order of the seven conditions.
REASONS = (
    "run_not_found", "proposal_not_found", "capability_not_found", "another_engagement",       # 1
    "run_not_succeeded", "capability_of_another_proposal",                                     # 2
    "decision_not_allowed", "approval_not_recorded",                                           # 3
    "scope_object_not_found", "provenance_incomplete", "produced_edge_not_found",              # 4
    "raw_file_not_found", "raw_sha256_differs", "audit_record_not_found",
    "audit_sha256_differs",                                                                    # 5
    "not_marked_untrusted", "view_failed", "output_truncated", "egress_proxy_answer",          # 6
    "source_not_found", "source_is_not_web_get", "source_differs", "source_excluded",          # 7
)
FINGERPRINT = "http.fingerprint"
WEB_GET = "web.get"

#: One statement: every part of the answer is of one snapshot. Row-level security limits each table
#: to the engagement; ``judge`` compares the ids again.
_SQL = """
    SELECT
      (SELECT jsonb_agg(to_jsonb(t)) FROM evidence t) AS evidence,
      (SELECT jsonb_agg(to_jsonb(t)) FROM tool_runs t) AS runs,
      (SELECT jsonb_agg(to_jsonb(t)) FROM (
          SELECT proposal_id, engagement_id, action, target, reason, decision, decision_reasons,
                 pipeline_stage, authorized_scope_object_id, classified_asset_id,
                 provenance_complete, created_at FROM action_proposals) t) AS proposals,
      (SELECT jsonb_agg(to_jsonb(t)) FROM (
          SELECT capability_id, engagement_id, proposal_id, approval_id FROM capabilities) t)
          AS capabilities,
      (SELECT jsonb_agg(to_jsonb(t)) FROM (
          SELECT approval_id, engagement_id, proposal_id FROM approvals) t) AS approvals,
      (SELECT jsonb_agg(to_jsonb(t)) FROM (
          SELECT scope_object_id, engagement_id FROM scope_registry) t) AS scope_objects,
      (SELECT jsonb_agg(to_jsonb(t)) FROM (
          SELECT asset_id, engagement_id, classification_source, classification_authority
          FROM metadata_registry) t) AS assets,
      (SELECT jsonb_agg(to_jsonb(t)) FROM (
          SELECT engagement_id, from_id, to_id FROM provenance_edges
          WHERE relation = 'produced' AND from_type = 'tool_run' AND to_type = 'evidence') t)
          AS produced,
      (SELECT jsonb_agg(to_jsonb(t)) FROM (
          SELECT engagement_id, subject_id, payload ->> 'raw_sha256' AS raw_sha256 FROM audit_log
          WHERE event_type = 'evidence.recorded' AND subject_type = 'evidence') t) AS recorded
"""


class ReportRefused(RuntimeError):
    """No report is made. ``code`` is one of :data:`REFUSALS`."""

    def __init__(self, code: str) -> None:
        assert code in REFUSALS, code
        super().__init__(code)
        self.code = code


@dataclass(frozen=True)
class Rows:
    """What was read, each table as a list of rows."""

    engagement_id: str
    evidence: list[dict[str, Any]] = field(default_factory=list)
    runs: list[dict[str, Any]] = field(default_factory=list)
    proposals: list[dict[str, Any]] = field(default_factory=list)
    capabilities: list[dict[str, Any]] = field(default_factory=list)
    approvals: list[dict[str, Any]] = field(default_factory=list)
    scope_objects: list[dict[str, Any]] = field(default_factory=list)
    assets: list[dict[str, Any]] = field(default_factory=list)
    produced: list[dict[str, Any]] = field(default_factory=list)
    recorded: list[dict[str, Any]] = field(default_factory=list)


@dataclass(frozen=True)
class Item:
    """One evidence row with what it hangs on. ``reasons`` is empty when it counts."""

    evidence: Mapping[str, Any]
    run: Mapping[str, Any] | None
    proposal: Mapping[str, Any] | None
    capability: Mapping[str, Any] | None
    asset: Mapping[str, Any] | None
    reasons: tuple[str, ...]
    source: Item | None = None

    @property
    def evidence_id(self) -> str:
        return self.evidence["evidence_id"]

    @property
    def action(self) -> str | None:
        return self.proposal["action"] if self.proposal else None

    @property
    def view(self) -> Mapping[str, Any]:
        return self.evidence["derived_view"]

    @property
    def params(self) -> Mapping[str, Any]:
        found = self.run["normalized_params"] if self.run else None
        return found if isinstance(found, Mapping) else {}

    @property
    def collected_at(self) -> datetime:
        return datetime.fromisoformat(self.evidence["raw_collected_at"]).astimezone(UTC)


def load(engagement_id: str) -> Rows:
    """Every row the report needs, or :class:`ReportRefused`."""
    if engagement_id.strip().upper().startswith(SHADOW_PREFIX):
        raise ReportRefused(SHADOW_REFUSED)
    with engagement_scope(engagement_id) as conn:
        conn.execute(text("SET TRANSACTION READ ONLY"))
        customer = conn.execute(
            text("SELECT customer_id FROM engagements WHERE engagement_id = :e"),
            {"e": engagement_id}).scalar_one_or_none()
        if customer is None:
            raise ReportRefused(NOT_FOUND)
        if customer == SHADOW_CUSTOMER:
            raise ReportRefused(SHADOW_REFUSED)
        found = conn.execute(text(_SQL)).mappings().one()
        return Rows(engagement_id, **{name: list(rows or ()) for name, rows in found.items()})


def _sha256(path: str) -> str | None:
    """The sha256 of the raw file made again, or None when it cannot be read. A relative path is
    the repository's, where the program that wrote it runs."""
    try:
        with open(REPO_ROOT / path, "rb") as handle:
            return hashlib.file_digest(handle, "sha256").hexdigest()
    except OSError:
        return None


def judge(rows: Rows) -> list[Item]:
    """Every evidence row, oldest first, with the reasons it does not count."""
    runs = {row["run_id"]: row for row in rows.runs}
    proposals = {row["proposal_id"]: row for row in rows.proposals}
    capabilities = {row["capability_id"]: row for row in rows.capabilities}
    approvals = {row["approval_id"]: row for row in rows.approvals}
    scopes = {row["scope_object_id"]: row for row in rows.scope_objects}
    assets = {row["asset_id"]: row for row in rows.assets}
    edges = {(row["from_id"], row["to_id"]) for row in rows.produced
             if row["engagement_id"] == rows.engagement_id}
    recorded: dict[str, list[Any]] = {}
    for row in rows.recorded:
        if row["engagement_id"] == rows.engagement_id:
            recorded.setdefault(row["subject_id"], []).append(row["raw_sha256"])

    def one(evidence: Mapping[str, Any]) -> Item:
        why: list[str] = []
        run = runs.get(evidence["run_id"])
        proposal = proposals.get(run["proposal_id"]) if run else None
        capability = capabilities.get(run["capability_id"]) if run else None
        for row, code in ((run, "run_not_found"), (proposal, "proposal_not_found"),
                          (capability, "capability_not_found")):
            if row is None:
                why.append(code)
        if any(row is not None and row["engagement_id"] != rows.engagement_id
               for row in (evidence, run, proposal, capability)):
            why.append("another_engagement")
        if run and run["status"] != "succeeded":
            why.append("run_not_succeeded")
        if run and capability and capability["proposal_id"] != run["proposal_id"]:
            why.append("capability_of_another_proposal")
        if proposal:
            if proposal["decision"] == "HUMAN_APPROVAL":
                approval = approvals.get(capability["approval_id"]) if capability else None
                if (approval is None or approval["proposal_id"] != proposal["proposal_id"]
                        or approval["engagement_id"] != rows.engagement_id):
                    why.append("approval_not_recorded")
            elif proposal["decision"] != "ALLOW":
                why.append("decision_not_allowed")
            scope = scopes.get(proposal["authorized_scope_object_id"])
            if scope is None or scope["engagement_id"] != rows.engagement_id:
                why.append("scope_object_not_found")
            if proposal["provenance_complete"] is not True:
                why.append("provenance_incomplete")
        if (evidence["run_id"], evidence["evidence_id"]) not in edges:
            why.append("produced_edge_not_found")
        why += _raw(evidence, recorded.get(evidence["evidence_id"], []))
        why += _view(evidence["derived_view"])
        asset = assets.get(proposal["classified_asset_id"]) if proposal else None
        return Item(evidence, run, proposal, capability, asset, tuple(why))

    items = {row["evidence_id"]: one(row) for row in rows.evidence}
    for ident, item in list(items.items()):
        if item.action == FINGERPRINT:
            items[ident] = _with_source(item, items)
    return sorted(items.values(), key=lambda item: (item.collected_at, item.evidence_id))


def _raw(evidence: Mapping[str, Any], recorded: list[Any]) -> list[str]:
    why = []
    actual = _sha256(evidence["raw_artifact_path"])
    if actual is None:
        why.append("raw_file_not_found")
    elif actual != evidence["raw_sha256"]:
        why.append("raw_sha256_differs")
    if len(recorded) != 1:
        why.append("audit_record_not_found")
    elif recorded[0] != evidence["raw_sha256"]:
        why.append("audit_sha256_differs")
    return why


def _view(view: Any) -> list[str]:
    if not isinstance(view, Mapping) or view.get("untrusted_content") is not True:
        return ["not_marked_untrusted"]
    return [name for name in ("view_failed", "output_truncated", "egress_proxy_answer")
            if view.get(name) not in (None, False)]


def _with_source(item: Item, items: Mapping[str, Item]) -> Item:
    """A fingerprint counts only when the response it read counts too, and is that response."""
    context = item.run["execution_context"] if item.run else None
    context = context if isinstance(context, Mapping) else {}
    source = items.get(context.get("source_evidence_id"))
    why = list(item.reasons)
    if source is None:
        why.append("source_not_found")
    elif source.action != WEB_GET:
        why.append("source_is_not_web_get")
    else:
        if context.get("source_raw_sha256") != source.evidence["raw_sha256"]:
            why.append("source_differs")
        if source.reasons:
            why.append("source_excluded")
    return Item(item.evidence, item.run, item.proposal, item.capability, item.asset, tuple(why),
                source)


def accepted(items: list[Item]) -> list[Item]:
    return [item for item in items if not item.reasons]


def excluded(items: list[Item]) -> list[Item]:
    return [item for item in items if item.reasons]


def run_counts(rows: Rows) -> dict[str, Counter]:
    """For each action, how many runs there were and how many succeeded."""
    actions = {row["proposal_id"]: row["action"] for row in rows.proposals}
    counts: dict[str, Counter] = {}
    for run in rows.runs:
        counter = counts.setdefault(actions.get(run["proposal_id"]) or "unknown", Counter())
        counter["runs"] += 1
        counter["succeeded"] += run["status"] == "succeeded"
    return counts


def waiting(rows: Rows) -> list[dict[str, Any]]:
    """The proposals that wait for a person, oldest first."""
    return sorted((row for row in rows.proposals if row["pipeline_stage"] == "awaiting_approval"),
                  key=lambda row: (row["created_at"], row["proposal_id"]))
