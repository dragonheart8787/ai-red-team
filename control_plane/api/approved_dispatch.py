"""Dispatch an approved proposal: issue the capability at the moment of use (D58-8, D61).

``grant_approval`` records one fact -- *a human approved this proposal* -- and stops. It issues no
capability. Until D61 it did (a 60-second one), and nothing in ``control_plane/`` or ``agents/``
ever dispatched it: the capability simply aged out while the proposal sat approved. A capability's
lease is anchored to the transaction that issues it, so issuing at grant time guaranteed the lease
was spent on the human's latency (D58: 3 s TTL + a 4 s reviewer = born expired). The two problems
have one cause -- the capability was issued when the decision was made, not when it was used.

:func:`dispatch_approved` is the "approved, awaiting dispatch" path. It is an explicit call, not a
scheduler: whoever decides *when* approved work runs (the production orchestrator, D58-1..4)
calls it for one proposal. It then:

1. reads the approved proposal back from committed rows (the proposal, the approval, the facts the
   decision stage established) -- nothing is carried in memory from the grant;
2. asks the broker **now** -- engagement active, kill switch, approval live and unexpired, scope
   object still standing, policy unchanged since the decision (``expected_policy_version``) --
   and issues the capability in that same transaction as the ``approved -> capability_issued``
   transition;
3. dispatches immediately through the same dispatch functions the ALLOW path uses.

Steps 2 and 3 are **the D60 stages, not a copy of them**: this module builds a ``_Run`` and hands
it to ``function_api._drive``, whose ``_issue`` takes the conditional UPDATE and ``_dispatch``
takes the next one. There is no second transaction handler to drift from the first.

**Held against the world as it is now (D58-8, same round).** Issuing late closes the lease problem;
it does not by itself answer "is this still the thing the human approved?". Before it issues,
``dispatch_approved`` re-derives -- from the stored proposal, not from a cached verdict -- the
canonical target, the authorization, the classification and the OPA decision, and compares them with
the ``snapshot`` the approval recorded (``approvals.snapshot``, written at grant and fixed by a
trigger, as is ``proposal_id``). Any difference refuses and closes the proposal. An approval
narrows; it never makes an operation permitted that the present state forbids, and it never covers a
change the approver did not see. The capability is issued with the *approval's* recorded
constraints, and a proposal that now asks for anything else is refused.

What is *not* here: the approved capability is credential-less, because an approval names no
credential (D58 report §5). ``ad.collect`` therefore still cannot run on this path -- see
:func:`dispatch_approved` and ACCEPTANCE 5.56. Choosing a credential for an approved proposal is
D58-15's question and is not answered by threading a caller-supplied id through here.

**Held to its signature (D69-APPROVE).** The last thing the re-validation asks is the signed
document the approval keeps: it is verified again, whole, for this proposal, and the values the
action runs with (networks, nameserver, image) are the registered ones the approval recorded, never
the caller's (``caller_values_refused``). Once they are verified the image is run by its id, for
every action: a name can be given to another image after that. A row somebody wrote into
``approvals`` approves nothing.

The state a proposal sits in between the grant and this call is ``approved`` (``stages.APPROVED``),
visible with :func:`list_approved_awaiting_dispatch`.
"""

from __future__ import annotations

import json
from collections.abc import Mapping, Sequence
from types import SimpleNamespace
from typing import Any

from sqlalchemy import Connection, text

from agents.base_agent import ProposedAction
from control_plane.api import approval_document, execution_parameters
from control_plane.api import function_api as fa
from control_plane.api.approvals import (
    _APPROVED_BUDGET_SECONDS,
    approval_fields,
    approval_snapshot,
)
from control_plane.canonicalizer.authorization import resolve_authorization
from control_plane.canonicalizer.metadata import resolve_metadata
from control_plane.canonicalizer.target import CanonicalizationError, normalize_target
from control_plane.capability.broker import Budget
from control_plane.orchestrator import stages
from control_plane.plan_fit import relation as plan_relation
from control_plane.policy.merge import EffectivePolicy
from control_plane.registry.scope_registry import list_scope_objects
from control_plane.state.db import engagement_scope
from tool_gateway.sandbox import DockerSandbox

# Why a post-approval re-validation refuses. Stable codes: they land in the stage detail, the audit
# trail and the outcome.
APPROVAL_NOT_FOR_PROPOSAL = "approval_not_for_this_proposal"
APPROVAL_SNAPSHOT_MISSING = "approval_snapshot_missing"
TARGET_CHANGED = "target_changed"
TARGET_NOT_CANONICALIZABLE = "target_not_canonicalizable"
ACTION_CHANGED = "action_changed"
AUTHORIZATION_CHANGED = "authorization_changed"
CLASSIFICATION_CHANGED = "classification_changed"
POLICY_NOW_DENIES = "policy_now_denies"
NEW_APPROVAL_REASONS = "new_approval_reasons"
SCOPE_EXCEEDS_APPROVAL = "execution_scope_exceeds_approval"
# D69-APPROVE: the caller of a dispatch gives none of the registered values.
CALLER_VALUES_REFUSED = "caller_values_refused"


def list_approved_awaiting_dispatch(
    conn: Connection, *, engagement_id: str, older_than_seconds: float | None = None,
    limit: int = 50,
) -> list[dict[str, Any]]:
    """Proposals a human approved that nothing has dispatched yet, oldest first (D61).

    The externally queryable form of the ``approved`` stage, in the sense D60's stages are:
    committed state, readable without running anything. It is also the interface D58-9's
    reconciler will use -- ``older_than_seconds`` selects the ones that have waited too long, and
    ``approval_live`` says whether the approval itself has since expired or been revoked (in which
    case a dispatch attempt would be refused and the proposal needs a human, not a retry).

    Read-only, RLS-confined, writes nothing. It does not decide that anything is *stuck*: a
    proposal can be approved and legitimately waiting its turn. Deciding what "too long" means is
    the caller's.
    """
    rows = conn.execute(
        text("""
            SELECT p.proposal_id, p.task_id, p.agent_id, p.action,
                   p.target ->> 'normalized' AS target, p.stage_detail AS approval_id,
                   p.stage_updated_at AS approved_at,
                   EXTRACT(EPOCH FROM (now() - p.stage_updated_at)) AS waiting_seconds,
                   a.approved_by, a.approved_scope, a.valid_until,
                   (a.approval_id IS NOT NULL AND a.revoked IS FALSE
                        AND a.valid_until > now()) AS approval_live
            FROM action_proposals p
            LEFT JOIN approvals a ON a.approval_id = p.stage_detail
            WHERE p.pipeline_stage = :approved
              AND (CAST(:older AS double precision) IS NULL
                   OR p.stage_updated_at <= now() - make_interval(secs => :older))
            ORDER BY p.stage_updated_at ASC, p.proposal_id ASC
            LIMIT :limit
        """),
        {"approved": stages.APPROVED, "older": older_than_seconds,
         "limit": max(0, int(limit))},
    ).mappings().all()
    return [dict(r) for r in rows]


def _normalised(value: Any) -> Any:
    return json.loads(json.dumps(value, sort_keys=True, default=str))


def _approval_row(engagement_id: str, approval_id: str | None) -> dict[str, Any] | None:
    if not approval_id:
        return None
    with engagement_scope(engagement_id) as conn:
        row = conn.execute(
            text("SELECT approval_id, proposal_id, action_class, resource, constraints, "
                 "snapshot FROM approvals WHERE approval_id = :a"),
            {"a": approval_id},
        ).mappings().one_or_none()
    return dict(row) if row else None


def approved_constraints(approval: Mapping[str, Any] | None) -> dict[str, Any]:
    """The capability constraints an approval covers: what it recorded, plus the host.

    The ceiling for the capability issued from it. ``resource`` is ``<type>:<value>`` (§4.7) and
    the host constraint is that value, which is how ``approval_fields`` split them at grant.
    """
    if approval is None:
        return {}
    constraints = dict(approval["constraints"] or {})
    if approval["resource"]:
        constraints["host"] = approval["resource"].split(":", 1)[1]
    return _normalised(constraints)


def _rederive(
    *, engagement_id: str, proposal: Mapping[str, Any], approval: Mapping[str, Any] | None,
    policy: EffectivePolicy,
) -> tuple[str, ...]:
    """The reasons the approval no longer covers the world, from a fresh canonicalize/resolve/OPA.

    Empty means it still does. Reads only; calls OPA with no transaction open.
    """
    if approval is None or approval["proposal_id"] != proposal["proposal_id"]:
        return (APPROVAL_NOT_FOR_PROPOSAL,)
    if approval["action_class"] != proposal["action"]:
        return (APPROVAL_NOT_FOR_PROPOSAL,)
    approved = approval["snapshot"]
    if not approved:
        return (APPROVAL_SNAPSHOT_MISSING,)

    reasons: list[str] = []
    try:
        target = normalize_target(dict(proposal["target"]))
    except CanonicalizationError:
        return (TARGET_CHANGED,)
    with engagement_scope(engagement_id) as conn:
        resolution = resolve_authorization(
            conn, target=target, action=proposal["action"],
            authorization=dict(proposal["authorization"]),
        )
        metadata = resolve_metadata(conn, target=target)
        scope_objects = list_scope_objects(conn)
    now = approval_snapshot(
        {"action": proposal["action"], "decision_reasons": approved["approval_reasons"]},
        target, resolution, metadata,
    )
    if now["target"] != approved["target"]:
        reasons.append(TARGET_CHANGED)
    if now["action"] != approved["action"]:
        reasons.append(ACTION_CHANGED)
    if now["authorization"] != approved["authorization"]:
        reasons.append(AUTHORIZATION_CHANGED)
    if now["classification"] != approved["classification"]:
        reasons.append(CLASSIFICATION_CHANGED)

    hints = proposal["reviewer_hints"] or {}
    decision = fa.evaluate_policy(
        proposal=ProposedAction(
            action=proposal["action"], target=dict(proposal["target"]),
            authorization=dict(proposal["authorization"]),
            discovery=dict(proposal["discovery"]), writes_data=proposal["writes_data"],
            changes_state=proposal["changes_state"],
        ),
        target=target, authorization=resolution, metadata=metadata, policy=policy,
        scope_objects=scope_objects, budget=Budget(max_duration_seconds=_APPROVED_BUDGET_SECONDS),
        risk_hint=hints.get("risk_hint"),
        possible_sensitive_data_hint=tuple(hints.get("possible_sensitive_data_hint") or ()),
        # D68: the signal as it was at the decision, replayed -- never recomputed from this rebuilt
        # proposal (it has no task_id) and never from the task's status now (a task that finished
        # while the approval waited is the ordinary case). Absent stays absent: a proposal decided
        # before the signal existed has none, and nothing here invents one.
        plan_fit=plan_relation.policy_signal(hints["plan_fit"]) if "plan_fit" in hints else None,
    )
    if decision.decision == fa.DENY:
        reasons.append(POLICY_NOW_DENIES)
    elif decision.decision == fa.HUMAN_APPROVAL:
        # Still wants a human: only for the reasons the human was shown and approved.
        unseen = sorted(set(decision.approval_reasons) - set(approved["approval_reasons"]))
        if unseen:
            reasons.append(NEW_APPROVAL_REASONS)

    # The proposal may not now ask for more than was approved.
    derived = _normalised(approval_fields(
        {"target": proposal["target"], "action": proposal["action"]}, target,
        valid_for_seconds=0)["capability_constraints"])
    if derived != approved_constraints(approval):
        reasons.append(SCOPE_EXCEEDS_APPROVAL)
    if not reasons:
        refused = _document_refusal(engagement_id, proposal, approved)
        if refused is not None:
            reasons.append(refused)
    return tuple(dict.fromkeys(reasons))


def _document_refusal(engagement_id: str, proposal: Mapping[str, Any],
                      approved: Mapping[str, Any]) -> str | None:
    """Why the signed document the approval keeps does not approve this proposal now, or None
    (D69-APPROVE). A row of ``approvals`` is not believed for being there: whoever can write one
    cannot sign. The values it is to run with have to be the registered ones still."""
    kept = approved.get("document")
    kept = kept if isinstance(kept, Mapping) else {}
    given = [kept.get(name) for name in ("text", "signature")]
    if not all(isinstance(value, str) for value in given):
        return approval_document.SIGNATURE_REQUIRED
    try:
        with engagement_scope(engagement_id) as conn:
            # What is verified is what was read, and will run: not a row changed in between.
            present = conn.execute(
                text('SELECT action, target, "authorization" FROM action_proposals '
                     "WHERE proposal_id = :p FOR UPDATE"),
                {"p": proposal["proposal_id"]}).mappings().one()
            if any(present[name] != proposal[name] for name in present):
                return TARGET_CHANGED
            approval_document.verify_approved(
                conn, engagement_id=engagement_id, proposal_id=proposal["proposal_id"],
                document=given[0].encode(), signature=given[1].encode())
            now = approval_document.execution_record(
                conn, proposal, approval_document.registration_of(engagement_id))
    except approval_document.DocumentRefused as exc:
        return exc.code
    if _normalised(now) != approved.get("execution"):
        return approval_document.EXECUTION_VALUES_CHANGED
    return None


def dispatch_approved(
    *,
    engagement_id: str,
    proposal_id: str,
    policy: EffectivePolicy,
    actor: str = "orchestrator",
    sandbox=None,
    network_allowlist: Sequence[str] | None = None,
    execution_context: Mapping[str, Any] | None = None,
    proxy_url: str | None = None,
    ca_cert_pem: str | None = None,
    proxy_cert_spki: str | None = None,
) -> fa.ActionOutcome:
    """Issue the capability for an approved proposal now, and dispatch it.

    Takes no connection, like :func:`~control_plane.api.function_api.propose_action`: the stages
    it drives open their own short transactions. It does not choose *which* proposal or *when*;
    it is called for one.

    * ``approved``                 -- re-validated against the present registries and policy
      (``policy`` is the effective policy *now*, as the caller loads it), then issued and
      dispatched; the outcome is the run's. A refusal at re-validation closes the proposal with
      ``approval_revalidation_failed:<reasons>`` and the outcome is a DENY.
    * ``awaiting_approval``        -- refused (``not_approved``): a human has not said yes.
    * any later or terminal stage  -- reported from the committed rows, **not re-run**. Calling
      this twice dispatches once: the first call's ``approved -> capability_issued`` transition is
      a conditional UPDATE, so the second finds the stage moved on. A proposal found
      ``dispatching`` is the reconciler's, as in ``propose_action``; so is one found
      ``capability_issued``, whose approval this call has not verified
      (``approval_not_revalidated``).
    * ``approved``, and a network, proxy or certificate given for an action whose values are
      registered (``execution_parameters.REGISTERED_VALUES``) -- refused
      (``caller_values_refused``), and the approval stands.
    * unknown to this engagement   -- refused (``unknown_proposal``); RLS makes another
      engagement's id the same.

    If the broker refuses (approval expired or revoked, kill switch, engagement no longer active,
    scope object withdrawn, policy changed since the decision) the proposal **closes** with
    ``capability_refused:<reasons>`` and the outcome is a DENY -- the same handling as an ALLOW
    whose issue is refused. Fail-closed: a refused approval is not retried by a side door; the
    operator re-proposes.

    No ``credential_id``: the approved capability carries none, so ``ad.collect`` is refused by
    ``dispatch_collection`` (``unbuildable_plan``) exactly as before. See the module docstring.
    """
    with engagement_scope(engagement_id) as conn:
        row = conn.execute(
            text("""
                SELECT proposal_id, action, target, "authorization", discovery, task_id,
                       agent_id, resources, expected_data, writes_data, changes_state, reason,
                       requested_capability_ttl_seconds, pipeline_stage, stage_detail,
                       decided_policy_version, reviewer_hints
                FROM action_proposals WHERE proposal_id = :p
            """),
            {"p": proposal_id},
        ).mappings().one_or_none()

    if row is None:
        return fa.ActionOutcome(
            decision=fa.DENY, proposal_id=proposal_id, failure="unknown_proposal",
        )
    try:
        target = normalize_target(dict(row["target"]))
    except CanonicalizationError:
        # Stored before a rule was tightened (R46, plan item 292). An approved one is closed by the
        # re-validation below (``target_changed``) and a finished one is reported from its rows;
        # neither needs the target. In any other stage there is something left to run: refused.
        target = None
        if row["pipeline_stage"] in (
                stages.RECEIVED, stages.DECIDED, stages.CAPABILITY_ISSUED):
            return fa.ActionOutcome(
                decision=fa.DENY, proposal_id=proposal_id,
                deny_reasons=(TARGET_NOT_CANONICALIZABLE,), failure=TARGET_NOT_CANONICALIZABLE,
            )
    proposal = ProposedAction(
        action=row["action"], target=dict(row["target"]),
        authorization=dict(row["authorization"]), discovery=dict(row["discovery"]),
        task_id=row["task_id"], resources=tuple(row["resources"]),
        expected_data=tuple(row["expected_data"]), writes_data=row["writes_data"],
        changes_state=row["changes_state"], reason=row["reason"] or "",
        requested_capability_ttl_seconds=row["requested_capability_ttl_seconds"] or 60,
    )
    given = {"network_allowlist": network_allowlist, "proxy_url": proxy_url,
             "ca_cert_pem": ca_cert_pem, "proxy_cert_spki": proxy_cert_spki}
    parameters: dict[str, Any] = {"sandbox": sandbox}
    stage = row["pipeline_stage"]
    approval = _approval_row(engagement_id, row["stage_detail"]) \
        if stage == stages.APPROVED else None
    if stage == stages.APPROVED and row["action"] in execution_parameters.REGISTERED_VALUES:
        # What it runs with is what was signed for: the approval's own record of it, which the
        # re-validation below compares with the registration before anything is issued.
        if any(value is not None for value in given.values()):
            return fa.ActionOutcome(
                decision=fa.HUMAN_APPROVAL, proposal_id=proposal_id, failure=CALLER_VALUES_REFUSED)
        try:
            parameters = execution_parameters.parameters_for(
                row["action"], sandbox=sandbox if sandbox is not None else DockerSandbox(),
                values=SimpleNamespace(**dict((approval or {})["snapshot"]["execution"])))
        except (KeyError, TypeError, ValueError, AttributeError):
            pass    # a record without them: the re-validation refuses it and closes the proposal
    run = fa._Run(
        engagement_id=engagement_id, proposal=proposal, target=target, reviewer=None,
        policy=None, agent_id=row["agent_id"], actor=actor, execution_context=execution_context,
        capability_ttl_seconds=row["requested_capability_ttl_seconds"] or 60,
        requested_budget=Budget(max_duration_seconds=_APPROVED_BUDGET_SECONDS),
        credential_id=None, **{**given, **parameters},
    )
    if stage == stages.AWAITING_APPROVAL:
        return fa.ActionOutcome(
            decision=fa.HUMAN_APPROVAL, proposal_id=proposal_id, failure="not_approved",
        )
    if stage == stages.APPROVED:
        # The approval the grant recorded in the stage detail, committed with the transition.
        # Whether it is still *valid* is not decided here -- the broker asks, at issue.
        approval_id = row["stage_detail"]
        if not approval_id:
            return fa.ActionOutcome(
                decision=fa.HUMAN_APPROVAL, proposal_id=proposal_id,
                failure="approval_missing",
            )
        def revalidate() -> tuple[str, ...]:
            reasons = _rederive(engagement_id=engagement_id, proposal=dict(row),
                                approval=approval, policy=policy)
            if not reasons:
                # Verified, and from here on by its id: whatever the image's name is given to
                # between this and the container's start, what runs is what was signed for.
                run.sandbox = execution_parameters.sandbox_of_image(
                    approval["snapshot"]["execution"]["image"], run.sandbox)
            return reasons

        run.jit = fa._JitIssue(
            approval_id=approval_id,
            # The approval's own record is the ceiling for what is issued.
            constraints=approved_constraints(approval),
            expected_policy_version=row["decided_policy_version"],
            revalidate=revalidate,
        )
    # Any other stage: _drive reports it from the rows and runs nothing.
    return fa._drive(run, proposal_id)
