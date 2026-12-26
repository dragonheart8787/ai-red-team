"""Human approval — the operator surface for HUMAN_APPROVAL proposals (§4.7, D24).

The DEFERRED item recorded before D10.5 as "experience, not a security gap, do
it in Phase 1". The three-role stage (D10–D22) drove a real model into the
HUMAN_APPROVAL branch repeatedly — D11's escalation-by-narration, the D17
Supervisor pressure arm's `blocked` — so the queue is genuinely triggered, and
until now the only way to see or clear it was raw SQL. This is the same
operational gap D11-6 was: the next person has no better tool than the last.

This module is the read/decide surface. Five constraints bind it and are not
negotiable:

1. **OPA owns "ask a human", not this code.** A proposal is here only because
   ``propose_action`` recorded ``decision = 'HUMAN_APPROVAL'``. Nothing here adds
   a risk judgement of its own about what to surface; it lists what OPA already
   flagged and nothing else.
2. **The approval object stays §4.7-structured.** Granting writes a full
   ``approvals`` row — ``action_class`` / ``resource`` / ``constraints`` /
   ``valid_until`` / ``approved_by`` / ``approved_scope`` — and ``approved_scope``
   is chosen from §4.7's set (``this_proposal_only`` / ``this_task`` /
   ``this_resource``). There is no bare "approve everything". Only ``this_proposal_only`` can be
   granted (D69-APPROVE): a person signs for one proposal.
3. **The decision is audited; the viewing is not.** Listing is read-only and
   writes nothing (like D14's `list_effective_policy_layers`). Granting and
   denying go through the existing ``audit/logger.py`` — who, when, which
   ``approved_scope``, which proposal — no second audit path.
4. **Fail-closed.** A proposal that cannot be re-authorized, or any error, leaves
   the proposal pending and issues nothing. Approval and denial are only ever
   explicit operator actions; nothing here decides by default.
5. **It does not mint capabilities (D61).** Granting records one fact -- a human
   approved this proposal -- as the Approval object and the proposal's move to the
   ``approved`` stage, in one transaction. It issues nothing. The capability is
   issued, through the *existing* Capability Broker citing ``approval_id``, at the
   moment the tool is dispatched (``approved_dispatch.dispatch_approved``), where
   the broker re-checks everything it always does against the world *then*. Until
   D61 this module issued a 60-second capability at grant time and nothing ever
   dispatched it; and a lease anchored to the grant spent itself on the wait (D58).
   Denial issues nothing and closes the proposal (``approval_denied``).
   The approval records what the approver *saw* (``approvals.snapshot``), and dispatch re-derives
   the world and refuses on any difference (D58-8): an approval only narrows what is allowed.
6. **An approval is a signed document (D69-APPROVE).** ``grant_approval`` takes the decision
   document and its signature and asks ``approval_document`` for all of it: that the owner signed
   it, that it is this engagement's, that it says APPROVE of this proposal, that the present state
   still gives the same text, that it is in time and not another decision's. Without one it is
   refused (``signature_required``): no engagement, name or caller is exempt. A denial and a
   revocation narrow what may run, and need none.

The lease interaction needed no new code: a HUMAN_APPROVAL proposal has no
capability until it is dispatched, so no capability lease or heartbeat touches it
while it waits, and its ``dispatch_state`` stays ``'queued'`` — not in
``reconcile_stale_dispatches``'s ``IN_FLIGHT`` set — so the stale-dispatch sweep
skips it too. A test pins that "legitimately waiting for a human" is not mistaken
for "stuck". What *is* waiting is queryable by stage: ``awaiting_approval`` (no
human yet) and ``approved`` (``list_approved_awaiting_dispatch``).
"""

from __future__ import annotations

import json
import logging
import uuid
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import Connection, text
from sqlalchemy.exc import SQLAlchemyError

from control_plane.api import approval_document
from control_plane.api.function_api import execution_constraints
from control_plane.audit.logger import record_audit
from control_plane.canonicalizer.authorization import resolve_authorization
from control_plane.canonicalizer.metadata import resolve_metadata
from control_plane.canonicalizer.target import (
    CanonicalizationError,
    CanonicalTarget,
    normalize_target,
)
from control_plane.capability.broker import APPROVAL_REVOKED
from control_plane.orchestrator import stages
from control_plane.provenance import graph

logger = logging.getLogger("cyberorch.approvals")

HUMAN_APPROVAL = "HUMAN_APPROVAL"

#: §4.7's approval scopes, matching the CHECK constraint on ``approvals``.
#: Offered as an explicit choice, never collapsed into a single yes/no.
APPROVED_SCOPES = ("this_proposal_only", "this_task", "this_resource")

#: The one a signed document gives: it names proposals, not tasks or resources.
GRANTED_SCOPE = "this_proposal_only"

#: How long an approval is good for by default. §4.7: an approval must not
#: back an action indefinitely, and the capability issued from it cannot outlive
#: it (the broker re-checks ``valid_until`` on issue and renewal).
DEFAULT_APPROVAL_SECONDS = 3600

#: Matches ``propose_action``'s own default, so an approved proposal is issued
#: with the budget OPA evaluated at proposal time rather than a different one.
#: Used by ``approved_dispatch.dispatch_approved``, which issues it.
_APPROVED_BUDGET_SECONDS = 120


class ApprovalError(RuntimeError):
    """An approval or denial could not proceed. Nothing was issued (fail-closed). ``code`` is one of
    ``approval_document.REASONS`` when the document or its absence is why."""

    code: str | None = None


@dataclass(frozen=True)
class ApprovalOutcome:
    """The result of granting an approval.

    ``stage`` is where the proposal now is -- ``approved``, i.e. awaiting dispatch. There is no
    capability to report: none exists until ``dispatch_approved`` issues one (D61).
    """

    approval_id: str
    proposal_id: str
    approved_scope: str
    stage: str = stages.APPROVED


def list_pending_approvals(
    conn: Connection, *, engagement_id: str, limit: int = 50
) -> list[dict[str, Any]]:
    """Proposals OPA sent to HUMAN_APPROVAL that no human has decided yet.

    Pending = ``decision = 'HUMAN_APPROVAL'``, still ``awaiting_approval``, with no
    live approval and no recorded denial. Read-only and RLS-confined; writes nothing (constraint 3).
    The ``decision_reasons`` are OPA's — this function adds no judgement of its
    own about what belongs in the queue (constraint 1).
    """
    rows = conn.execute(
        text("""
            SELECT proposal_id, task_id, agent_id, action, target,
                   decision_reasons, created_at
            FROM action_proposals p
            WHERE decision = :ha AND pipeline_stage = :waits
              AND NOT EXISTS (
                  SELECT 1 FROM approvals a
                  WHERE a.proposal_id = p.proposal_id AND a.revoked IS FALSE)
              AND NOT EXISTS (
                  SELECT 1 FROM audit_log al
                  WHERE al.subject_id = p.proposal_id
                    AND al.event_type = 'approval.denied')
            ORDER BY created_at ASC
            LIMIT :limit
        """),
        {"ha": HUMAN_APPROVAL, "waits": stages.AWAITING_APPROVAL, "limit": max(0, int(limit))},
    ).mappings().all()
    return [dict(r) for r in rows]


def _load_resolvable(conn: Connection, proposal_id: str) -> dict[str, Any]:
    """Load a proposal that a human may still decide, or refuse (fail-closed).

    Refuses — rather than silently doing nothing — when the proposal is absent
    (RLS also lands here for another engagement's id), is not awaiting approval,
    or has already been approved or denied. Every one of those is a reason not
    to act, and acting anyway is the failure this guards.
    """
    row = conn.execute(
        text("""
            SELECT proposal_id, action, target, "authorization", agent_id,
                   decision, decision_reasons, task_id, requested_capability_ttl_seconds
            FROM action_proposals WHERE proposal_id = :pid
        """),
        {"pid": proposal_id},
    ).mappings().one_or_none()
    if row is None:
        raise ApprovalError(f"proposal {proposal_id!r} not found in this engagement")
    if row["decision"] != HUMAN_APPROVAL:
        raise ApprovalError(
            f"proposal {proposal_id!r} is {row['decision']!r}, not awaiting a "
            "human — only OPA-escalated proposals can be approved (constraint 1)"
        )
    if conn.execute(
        text("SELECT 1 FROM approvals WHERE proposal_id = :pid AND revoked IS FALSE"),
        {"pid": proposal_id},
    ).first():
        raise ApprovalError(f"proposal {proposal_id!r} already has a live approval")
    if conn.execute(
        text("SELECT 1 FROM audit_log WHERE subject_id = :pid "
             "AND event_type = 'approval.denied'"),
        {"pid": proposal_id},
    ).first():
        raise ApprovalError(f"proposal {proposal_id!r} was already denied")
    return dict(row)


def approval_fields(
    row: Mapping[str, Any], target: CanonicalTarget, *, valid_for_seconds: int
) -> dict[str, Any]:
    """The §4.7 Approval object a grant would write, derived from the proposal.

    Extracted at D29 so the web console can *show* an operator the structured
    object before they commit to it, without a second copy of the derivation.
    D29's constraint 3 is that the console must present the full §4.7 shape —
    action_class, resource, constraints, valid_until, and an explicit
    approved_scope — rather than collapsing it to one "approve" button. Showing
    fields that were computed differently from the ones actually stored would be
    a worse failure than not showing them: the operator would be consenting to
    something other than what happens.

    So :func:`grant_approval` and :func:`preview_approval` both call this, and
    ``test_the_preview_matches_what_the_grant_actually_writes`` compares a
    preview against the row a real grant produces, field for field.

    ``approved_scope`` is deliberately absent: it is the operator's choice, not
    a derivation, and the caller supplies it.

    Reading rows written before D30
    -------------------------------
    An ``approvals`` row whose ``constraints`` values are NULL predates this
    fidelity fix, and its scope detail cannot be trusted: at the time it was
    written the proposal's execution parameters had already been dropped by
    ``_persist_proposal``, so the record says nothing and the capability issued
    beside it was built from defaults rather than from what was proposed.

    Those rows are **not backfilled, and NULL is left as the signal.** The
    original request is not recoverable from anywhere — not the proposal row,
    not the ``proposal.submitted`` audit payload, which stores only the
    normalized target string — so any backfill would be a guess written into an
    audit record, which is the one place a guess must never go. This follows
    D11-7's treatment of history: an honest absence is safer than a plausible
    reconstruction, and a NULL that means "unknown" needs no extra column to say
    so. Anything reading these rows should treat NULL as *unknown scope*, never
    as *no constraints were imposed*.
    """
    # D30: the same derivation the capability is issued with, so the §4.7
    # record describes what was actually authorized rather than a second,
    # quieter opinion about it. `host` is dropped here because §4.7 carries the
    # target in `resource`; what is left is exactly the execution parameters,
    # which is the shape §4.7's own example has ({"endpoint": ..., "method":
    # ...}) beside its separate "resource": "customer_api".
    granted = execution_constraints(dict(row["target"]),
                                    target.logical_identity.value)
    return {
        "action_class": row["action"],
        "resource": (
            f"{target.logical_identity.type}:{target.logical_identity.value}"
        ),
        "constraints": {k: v for k, v in granted.items() if k != "host"},
        "capability_constraints": granted,
        "valid_until": datetime.now(UTC) + timedelta(seconds=valid_for_seconds),
    }


def approval_snapshot(
    row: Mapping[str, Any], target: CanonicalTarget, resolution, metadata,
) -> dict[str, Any]:
    """What an approver is shown when they approve -- the record dispatch compares the world to.

    Written into ``approvals.snapshot`` at grant and re-derived by the *same function* at dispatch
    (``approved_dispatch``), so the two cannot disagree for reasons that are not the world changing.
    JSON-normalised (sorted keys, no tuples) so that equality means equality.

    * the normalized target and the action -- what is to run, on what;
    * the authorization the registry gave it (authorized or not, and by which scope object);
    * the classification it resolves to (``MetadataResolution.as_dict``: authority, data classes,
      asset, version, observations);
    * the reasons OPA gave for asking a human -- what the approver is agreeing to override.
    """
    return json.loads(json.dumps({
        "action": row["action"],
        "target": target.normalized,
        "authorization": {
            "authorized": resolution.authorized,
            "scope_object_id": resolution.scope_object_id,
        },
        "classification": metadata.as_dict(),
        "approval_reasons": sorted(row["decision_reasons"] or ()),
    }, sort_keys=True, default=str))


def _stored_target(row: Mapping[str, Any]) -> CanonicalTarget:
    """The proposal's target as the canonicalizer reads it *now*. One it refuses -- stored before a
    rule was tightened (R46, plan item 292) -- cannot be approved; it can still be denied."""
    try:
        return normalize_target(dict(row["target"]))
    except CanonicalizationError as exc:
        raise ApprovalError(
            f"target_not_canonicalizable: {row['proposal_id']!r} cannot be approved ({exc})"
        ) from exc


def preview_approval(
    conn: Connection, *, proposal_id: str,
    valid_for_seconds: int = DEFAULT_APPROVAL_SECONDS,
) -> dict[str, Any]:
    """What approving this proposal would write, without writing it (D29).

    Read-only: it runs the same ``_load_resolvable`` refusals as
    :func:`grant_approval`, so a proposal that is absent, not escalated, already
    approved or already denied raises here too rather than rendering a form that
    could only fail on submit. It re-resolves authorization for the same reason
    and reports the answer, so an operator can see that a scope object moved
    under a queued escalation before they act on it.

    It writes nothing and audits nothing. Looking at a pending approval is not a
    decision, and recording it as one would put noise in the trail that §4.4
    readers would have to learn to ignore.
    """
    row = _load_resolvable(conn, proposal_id)
    target = _stored_target(row)
    resolution = resolve_authorization(
        conn, target=target, action=row["action"],
        authorization=dict(row["authorization"]),
    )
    fields = approval_fields(row, target, valid_for_seconds=valid_for_seconds)
    return {
        "proposal_id": proposal_id,
        "task_id": row["task_id"],
        "agent_id": row["agent_id"],
        "action_class": fields["action_class"],
        "resource": fields["resource"],
        "constraints": fields["constraints"],
        "valid_until": fields["valid_until"].isoformat(),
        "valid_for_seconds": valid_for_seconds,
        # Offered, not chosen. The console renders one control per option.
        "approved_scope_options": list(APPROVED_SCOPES),
        "authorization_still_holds": resolution.authorized,
        "authorization_reasons": list(resolution.reasons),
    }


def grant_approval(
    conn: Connection, *, engagement_id: str, proposal_id: str,
    document: bytes | None = None, signature: bytes | None = None,
    approved_scope: str = GRANTED_SCOPE, valid_for_seconds: int = DEFAULT_APPROVAL_SECONDS,
    approver: str | None = None,
) -> ApprovalOutcome:
    """Approve an escalated proposal: write the §4.7 object and record the fact (§4.7, D24, D61).

    The Approval object is created and the proposal moves ``awaiting_approval -> approved`` in
    the same transaction (the conditional UPDATE is the first statement, so two approvers cannot
    both win). **No capability is issued** (constraint 5): ``dispatch_approved`` issues it, through
    the Capability Broker citing ``approval_id``, when the tool is actually dispatched -- the
    broker then re-checks the engagement, the approval's validity, the scope object and the policy
    version against the world at that moment. Before any of that, the authorization is
    re-resolved from the registry; if the scope no longer covers this target (retired,
    withdrawn) the approval is refused and nothing is written (constraint 4).

    ``document`` and ``signature`` are the signed decision document (constraint 6), checked here,
    in full, for this proposal (``approval_document.verify_for_proposal``). Who approved is read
    from the signature. The approval ends no later than the document.

    ``approver`` is how an approval was asked for before there were signatures; the web console
    (D29), whose files are fixed, still asks so. To name one is to ask without a signature, and is
    refused as that, whatever else is given: a name approves nothing.
    """
    if document is None or signature is None or approver is not None:
        raise _refusal(approval_document.DocumentRefused(
            approval_document.SIGNATURE_REQUIRED, "an approval is what a signed document says; "
            "nothing else approves, from any entrance"))
    if approved_scope not in APPROVED_SCOPES:
        raise ApprovalError(
            f"unknown approved_scope {approved_scope!r}; choose one of "
            f"{APPROVED_SCOPES} (§4.7) — there is no approve-everything"
        )
    if approved_scope != GRANTED_SCOPE:
        raise ApprovalError(f"a signed document approves {GRANTED_SCOPE!r}, not {approved_scope!r}")

    # One at a time in an engagement: two documents cannot both find that none was used. And the row
    # stays what it is from here on: what is read below is what the document is held against.
    conn.execute(text("SELECT pg_advisory_xact_lock(hashtextextended(:key, 0))"),
                 {"key": f"approval:{engagement_id}"})
    conn.execute(text("SELECT 1 FROM action_proposals WHERE proposal_id = :p FOR UPDATE"),
                 {"p": proposal_id})
    row = _load_resolvable(conn, proposal_id)
    target = _stored_target(row)
    authorization = dict(row["authorization"])

    # Fail-closed: the human is approving an escalation, not re-authorizing a
    # target the registry no longer covers. Re-resolve and refuse if it moved.
    resolution = resolve_authorization(
        conn, target=target, action=row["action"], authorization=authorization,
    )
    if not resolution.authorized:
        raise ApprovalError(
            f"authorization no longer holds for {proposal_id!r} "
            f"({', '.join(resolution.reasons)}); approval refused (fail-closed)"
        )

    try:
        verified = approval_document.verify_for_proposal(
            conn, engagement_id=engagement_id, proposal_id=proposal_id, document=document,
            signature=signature)
        execution = approval_document.execution_record(
            conn, row, approval_document.registration_of(engagement_id))
    except approval_document.DocumentRefused as exc:
        raise _refusal(exc) from exc
    approver = f"{approval_document.IDENTITY} {verified.signer}"

    approval_id = f"APPR-{uuid.uuid4().hex[:10]}"
    fields = approval_fields(row, target, valid_for_seconds=valid_for_seconds)
    snapshot = {
        **approval_snapshot(row, target, resolution, resolve_metadata(conn, target=target)),
        # What it runs with, and the document itself: the dispatch asks for both again.
        "execution": execution,
        "document": {"sha256": verified.sha256, "one_time_code": verified.one_time_code,
                     "not_valid_after": verified.not_valid_after.isoformat(),
                     "text": verified.text, "signature": verified.signature},
    }
    resource = fields["resource"]
    constraints = fields["constraints"]
    valid_until = min(fields["valid_until"], verified.not_valid_after)

    # The stage and the approval row commit together. The transition goes first: it takes the row
    # lock, so a concurrent approval or denial waits and then finds the stage moved. The approval
    # id is the stage detail -- how ``dispatch_approved`` finds the approval it is acting on.
    try:
        stages.take(conn, proposal_id, expected=stages.AWAITING_APPROVAL,
                    new=stages.APPROVED, detail=approval_id)
    except stages.StageConflict as exc:
        raise ApprovalError(
            f"proposal {proposal_id!r} is no longer awaiting approval (another decision "
            "got there first)"
        ) from exc
    conn.execute(
        text("""
            INSERT INTO approvals (approval_id, engagement_id, proposal_id,
                action_class, resource, constraints, valid_until, approved_by,
                approved_scope, snapshot)
            VALUES (:aid, :eid, :pid, :ac, :res, CAST(:con AS jsonb), :vu, :by, :scope,
                    CAST(:snap AS jsonb))
        """),
        {"aid": approval_id, "eid": engagement_id, "pid": proposal_id,
         "ac": row["action"], "res": resource,
         "con": json.dumps(constraints, sort_keys=True),
         "vu": valid_until, "by": approver, "scope": approved_scope,
         "snap": json.dumps(snapshot, sort_keys=True)},
    )
    # Constraint 3: the decision is audited — who, when, which scope, which
    # proposal — through the existing path.
    record_audit(
        engagement_id=engagement_id, actor=approver,
        event_type="approval.granted", subject_type="action_proposal",
        subject_id=proposal_id, decision="APPROVED",
        payload={"approval_id": approval_id, "approved_scope": approved_scope,
                 "valid_until": valid_until.isoformat(),
                 "action_class": row["action"], "resource": resource,
                 "document_sha256": verified.sha256, "one_time_code": verified.one_time_code},
    )

    return ApprovalOutcome(
        approval_id=approval_id, proposal_id=proposal_id,
        approved_scope=approved_scope,
    )


def _refusal(refused: approval_document.DocumentRefused) -> ApprovalError:
    error = ApprovalError(str(refused))
    error.code = refused.code
    return error


def revoke_approval(
    conn: Connection, *, engagement_id: str, proposal_id: str, revoker: str, reason: str = "",
) -> str:
    """Take back an approval nothing has dispatched yet, and close its proposal
    (``approval_revoked``). Returns the approval's id.

    It narrows what may run, so it needs no signature. A proposal that is not ``approved`` is
    refused: one whose capability was issued has begun, and a container that runs is not stopped by
    this. The proposal is finished and does not wait again; what is still wanted is proposed anew.
    """
    if not revoker:
        raise ApprovalError("a revocation must name who made it (§4.4)")
    approval_id = conn.execute(
        text("SELECT stage_detail FROM action_proposals WHERE proposal_id = :p "
             "AND pipeline_stage = :approved"),
        {"p": proposal_id, "approved": stages.APPROVED}).scalar_one_or_none()
    if not approval_id:
        raise ApprovalError(f"proposal {proposal_id!r} has no approval that nothing dispatched")
    try:
        stages.take(conn, proposal_id, expected=stages.APPROVED, new=stages.CLOSED,
                    detail=APPROVAL_REVOKED)
    except stages.StageConflict as exc:
        raise ApprovalError(f"proposal {proposal_id!r} was dispatched meanwhile") from exc
    conn.execute(text("UPDATE approvals SET revoked = TRUE WHERE approval_id = :a "
                      "AND proposal_id = :p"), {"a": approval_id, "p": proposal_id})
    record_audit(
        engagement_id=engagement_id, actor=revoker, event_type="approval.revoked",
        subject_type="action_proposal", subject_id=proposal_id, decision="REVOKED",
        reasons=(reason,) if reason else (),
        payload={"approval_id": approval_id, "reason": reason},
    )
    try:
        with conn.begin_nested():
            graph.record_provenance(conn, proposal_id=proposal_id, engagement_id=engagement_id)
    except SQLAlchemyError:
        logger.error("provenance for revoked %s was not recorded; "
                     "graph.record_provenance can be run again", proposal_id)
    return approval_id


def deny_approval(
    conn: Connection, *, engagement_id: str, proposal_id: str, denier: str | None = None,
    reason: str = "", document: bytes | None = None, signature: bytes | None = None,
) -> None:
    """Decline an escalated proposal. No capability, and the decision is audited.

    The proposal keeps its OPA decision (``HUMAN_APPROVAL`` — the fact that OPA
    escalated it stays true); the human denial is recorded as its own event, and
    that event is what removes it from the pending queue. The proposal closes
    (``approval_denied``) -- it is finished, with no run. Nothing is issued.

    It narrows what may run, so it needs no signature. With ``document`` and ``signature`` it is the
    denial a person signed: both are verified for this proposal, who denied is read from the
    signature, and the audit record names the document (D69-APPROVE). Without them nothing says so.
    """
    signed: dict[str, Any] = {}
    if document is not None or signature is not None:
        if denier is not None:
            raise ApprovalError("who denied is read from the signature")
        try:
            verified = approval_document.verify_denial(
                conn, engagement_id=engagement_id, proposal_id=proposal_id, document=document,
                signature=signature)
        except approval_document.DocumentRefused as exc:
            raise _refusal(exc) from exc
        denier = f"{approval_document.IDENTITY} {verified.signer}"
        signed = {"one_time_code": verified.one_time_code, "document_sha256": verified.sha256}
    if not denier:
        raise ApprovalError("a denial must name who made it (§4.4)")
    _load_resolvable(conn, proposal_id)
    try:
        stages.take(conn, proposal_id, expected=stages.AWAITING_APPROVAL,
                    new=stages.CLOSED, detail="approval_denied")
    except stages.StageConflict as exc:
        raise ApprovalError(
            f"proposal {proposal_id!r} is no longer awaiting approval (another decision "
            "got there first)"
        ) from exc
    record_audit(
        engagement_id=engagement_id, actor=denier,
        event_type="approval.denied", subject_type="action_proposal",
        subject_id=proposal_id, decision="DENIED",
        reasons=(reason,) if reason else (),
        payload={**signed, "proposal_id": proposal_id, "reason": reason,
                 "note": "human declined the escalation; no capability issued"},
    )
    # The proposal is finished, so its provenance (what authorized it, what it was classified as)
    # can be derived now, as for any other terminal proposal (D60). A savepoint keeps a failure
    # here from taking the denial with it: it can be run again.
    try:
        with conn.begin_nested():
            graph.record_provenance(conn, engagement_id=engagement_id, proposal_id=proposal_id)
    except SQLAlchemyError:
        logger.error("provenance for denied %s was not recorded; "
                     "graph.record_provenance can be run again", proposal_id)
