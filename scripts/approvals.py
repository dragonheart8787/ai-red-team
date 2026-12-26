"""See and clear the human-approval queue (§4.7, D24).

The operator surface the DEFERRED item recorded before D10.5 asked for. A
proposal is here only because OPA decided ``HUMAN_APPROVAL``; this tool never
adds a judgement of its own about what to show or what to allow.

    python scripts/approvals.py --engagement ENG-... list
    python scripts/approvals.py --engagement ENG-... show [PROP-...]
    python scripts/approvals.py --engagement ENG-... deny PROP-... --reason "out of window"
    python scripts/approvals.py --engagement ENG-... revoke PROP-... --by alice --reason "..."
    python scripts/approvals.py --engagement ENG-... watch --interval 30
    python scripts/approvals.py --engagement ENG-... awaiting-dispatch [--older-than 300]

``show`` prints everything a person is asked about, as the decision document has it (D69-APPROVE):
what the system found, and apart from it what a model wrote. It writes nothing.

``approve`` is refused, always (``signature_required``, exit code 2, nothing written): an approval
is a decision document its owner signed (D69-APPROVE), and only the step that runs approved
proposals carries one. ``revoke`` takes back an approval nothing has dispatched yet and closes its
proposal; like ``deny``, it needs no signature. ``awaiting-dispatch`` lists what has been approved
and not yet run.

Same shape as ``scripts/policy_layers.py`` / ``scripts/global_audit.py``:
argparse, a readable default, ``--json`` where it helps. ``list`` and ``watch``
are read-only and write nothing; ``deny`` and ``revoke`` record the decision
through the ordinary audit path. It connects as ``cyberorch_app`` — no new
grant. Fail-closed: any error leaves the proposal pending and issues nothing.
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT))

from control_plane.api import approval_document  # noqa: E402
from control_plane.api.approvals import (  # noqa: E402
    APPROVED_SCOPES,
    ApprovalError,
    deny_approval,
    grant_approval,
    list_pending_approvals,
    revoke_approval,
)
from control_plane.api.approved_dispatch import list_approved_awaiting_dispatch  # noqa: E402
from control_plane.audit.query import reconstruct_decision  # noqa: E402
from control_plane.config import load_dotenv  # noqa: E402
from control_plane.state.db import engagement_scope  # noqa: E402


def _why(conn, proposal_id: str) -> list[str]:
    """The escalation's context, reusing D8's reconstruct_decision (constraint 1).

    Nothing is recomputed here — the reasons are OPA's, read back from the
    audit trail — so the reader sees why this proposal was flagged without
    running a second SQL query of their own.
    """
    out: list[str] = []
    chain = reconstruct_decision(conn, proposal_id=proposal_id)
    if chain.decision:
        out.append(f"      OPA decision: {chain.decision}")
    if chain.why():
        out.append(f"      approval reasons: {', '.join(chain.why())}")
    claim = chain.reviewer_claim()
    if claim:
        out.append(f"      reviewer said: risk={claim.get('risk_hint')} "
                   f"sensitive_hint={claim.get('possible_sensitive_data_hint')}")
    return out


def render(conn, pending: list[dict]) -> str:
    out: list[str] = [f"{len(pending)} proposal(s) awaiting human approval:", ""]
    for p in pending:
        ident = (p["target"] or {}).get("logical_identity", {})
        out.append(f"  {p['proposal_id']}  {p['action']} on "
                   f"{ident.get('type')}:{ident.get('value')}")
        out.append(f"      task={p['task_id']}  agent={p['agent_id']}  "
                   f"since {p['created_at']}")
        out.extend(_why(conn, p["proposal_id"]))
        out.append("")
    if not pending:
        out.append("  (none — nothing is waiting on you)")
        out.append("")
    return "\n".join(out)


def cmd_list(args) -> int:
    with engagement_scope(args.engagement) as conn:
        pending = list_pending_approvals(conn, engagement_id=args.engagement)
        if args.json:
            print(json.dumps(
                [{k: (str(v) if k == "created_at" else v) for k, v in p.items()}
                 for p in pending], indent=2, sort_keys=True, default=str))
        else:
            print(render(conn, pending))
    return 0


def cmd_show(args) -> int:
    """The decision document's own text of what waits (D69-APPROVE). Read-only."""
    try:
        with engagement_scope(args.engagement) as conn:
            shown = approval_document.show(
                conn, engagement_id=args.engagement, proposal_id=args.proposal_id)
    except approval_document.DocumentRefused as exc:
        print(f"refused: {exc}", file=sys.stderr)
        return 2
    print(shown, end="")
    return 0


def cmd_awaiting_dispatch(args) -> int:
    """Approved proposals nothing has dispatched yet (D61). Read-only."""
    with engagement_scope(args.engagement) as conn:
        rows = list_approved_awaiting_dispatch(
            conn, engagement_id=args.engagement, older_than_seconds=args.older_than)
    # The scheduler's reason for a proposal it did not dispatch (D62). Read as scheduler_reader --
    # the pipeline role has no grant on that table -- and only if that connection is configured.
    try:
        from control_plane.scheduler.skips import skip_reasons

        skips = skip_reasons(args.engagement)
        skips_note = None
    except RuntimeError:
        skips, skips_note = {}, "(scheduler reader not configured: skip reasons not shown)"
    for r in rows:
        reason, since = skips.get(r["proposal_id"], (None, None))
        r["skip_reason"], r["skipped_since"] = reason, since
    if args.json:
        print(json.dumps(rows, indent=2, sort_keys=True, default=str))
        return 0
    print(f"{len(rows)} approved proposal(s) awaiting dispatch:\n")
    if skips_note:
        print(f"  {skips_note}\n")
    for r in rows:
        live = "" if r["approval_live"] else "  [approval no longer live]"
        why = f"  [SKIPPED by the scheduler: {r['skip_reason']}]" if r["skip_reason"] else ""
        print(f"  {r['proposal_id']}  {r['action']} on {r['target']}  approved by "
              f"{r['approved_by']} {int(r['waiting_seconds'])}s ago{live}{why}")
    if not rows:
        print("  (none)")
    return 0


def cmd_approve(args) -> int:
    """Refused, by the function every entrance asks (D69-APPROVE): there is no document here."""
    try:
        with engagement_scope(args.engagement) as conn:
            grant_approval(conn, engagement_id=args.engagement, proposal_id=args.proposal_id)
    except ApprovalError as exc:
        print(f"refused: {exc}", file=sys.stderr)
    return 2


def cmd_revoke(args) -> int:
    try:
        with engagement_scope(args.engagement) as conn:
            approval_id = revoke_approval(
                conn, engagement_id=args.engagement, proposal_id=args.proposal_id,
                revoker=args.by, reason=args.reason or "")
    except ApprovalError as exc:
        print(f"refused: {exc}", file=sys.stderr)
        return 2
    print(f"revoked {approval_id} of {args.proposal_id}; the proposal is closed.")
    return 0


def cmd_deny(args) -> int:
    try:
        with engagement_scope(args.engagement) as conn:
            deny_approval(conn, engagement_id=args.engagement,
                          proposal_id=args.proposal_id, denier=args.by,
                          reason=args.reason or "")
    except ApprovalError as exc:
        print(f"refused: {exc}", file=sys.stderr)
        return 2
    print(f"denied {args.proposal_id}; no capability issued.")
    return 0


def cmd_watch(args) -> int:
    """Poll for new pending approvals. Not a daemon, not a push system — the
    minimum that means you do not have to keep re-running ``list`` by hand."""
    seen: set[str] = set()
    print(f"watching {args.engagement} every {args.interval}s "
          f"(ctrl-c to stop)...", file=sys.stderr)
    while True:
        try:
            with engagement_scope(args.engagement) as conn:
                pending = list_pending_approvals(conn, engagement_id=args.engagement)
                fresh = [p for p in pending if p["proposal_id"] not in seen]
                if fresh:
                    print(render(conn, fresh))
                seen = {p["proposal_id"] for p in pending}
        except Exception as exc:  # noqa: BLE001
            # Fail-closed: a failed poll changes nothing and never decides. Print
            # and keep watching rather than exiting on a transient error.
            print(f"poll failed (nothing changed): {exc}", file=sys.stderr)
        try:
            time.sleep(args.interval)
        except KeyboardInterrupt:
            print("stopped.", file=sys.stderr)
            return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Human approval queue (§4.7, D24).")
    parser.add_argument("--engagement", required=True, help="Engagement id.")
    parser.add_argument("--json", action="store_true", help="Machine-readable list.")
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("list", help="List proposals awaiting approval.")

    sh = sub.add_parser("show", help="Show all a person is asked about, as the document has it.")
    sh.add_argument("proposal_id", nargs="?", default=None, help="One proposal; all without it.")

    ap = sub.add_parser("approve", help="Refused: an approval needs a signed document.")
    ap.add_argument("proposal_id")
    ap.add_argument("--scope", default=None, choices=APPROVED_SCOPES, help="Not used.")
    ap.add_argument("--by", default=None, help="Not used.")
    ap.add_argument("--valid-hours", type=int, default=None, help="Not used.")

    rv = sub.add_parser("revoke", help="Take back an approval that nothing has dispatched.")
    rv.add_argument("proposal_id")
    rv.add_argument("--by", required=True, help="Who is revoking (recorded).")
    rv.add_argument("--reason", default="", help="Why (recorded).")

    dn = sub.add_parser("deny", help="Deny one proposal.")
    dn.add_argument("proposal_id")
    dn.add_argument("--by", required=True, help="Who is denying (recorded).")
    dn.add_argument("--reason", default="", help="Why (recorded).")

    ad = sub.add_parser("awaiting-dispatch",
                        help="List approved proposals that nothing has dispatched yet.")
    ad.add_argument("--older-than", type=float, default=None,
                    help="Only those waiting at least this many seconds.")

    wa = sub.add_parser("watch", help="Poll for new pending approvals.")
    wa.add_argument("--interval", type=int, default=30)

    args = parser.parse_args(argv)
    load_dotenv()
    return {
        "list": cmd_list, "show": cmd_show, "approve": cmd_approve,
        "deny": cmd_deny, "revoke": cmd_revoke, "watch": cmd_watch,
        "awaiting-dispatch": cmd_awaiting_dispatch,
    }[args.command](args)


if __name__ == "__main__":
    raise SystemExit(main())
