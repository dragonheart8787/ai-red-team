"""Ask which policy layers are in force, and why an action is denied (D14).

The command DEFERRED 11.1 asks for. It exists because "why is ``network.scan``
denied for this engagement" had no answer short of writing SQL against
``policy_layers`` — twice, in the D11 live run and again in D12.5 when a
container snapshot rolled the same nineteen global overlays back.

    python scripts/policy_layers.py --engagement ENG-...
    python scripts/policy_layers.py --engagement ENG-... --action network.scan
    python scripts/policy_layers.py --engagement ENG-... --json

Minimal on purpose, in the shape ``scripts/reviewer_baseline.py`` already uses:
argparse, a readable default, ``--json`` for anything that wants to parse it.

Read-only. It opens the ordinary ``engagement_scope`` connection — the same
``cyberorch_app`` role the pipeline runs as — and issues SELECTs. No new grant
exists for it, and none is needed.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT))

from control_plane.config import load_dotenv  # noqa: E402
from control_plane.policy.layers import (  # noqa: E402
    list_effective_policy_layers,
    list_frozen_out_baseline_changes,
    load_effective_policy,
)
from control_plane.state.db import engagement_scope  # noqa: E402


def _actions(layer) -> dict:
    """What the layer says of actions; a document that is none says nothing of any."""
    return {} if layer.problems else (layer.document.get("actions") or {})


def render(layers, policy, action: str | None, frozen_out=()) -> str:
    out: list[str] = []
    faulty = [layer for layer in layers if layer.problems]
    if faulty:
        out.append(f"EVERY ACTION IS DENY: {len(faulty)} document(s) below are no policy document "
                   "(reason code policy_document_invalid).")
        if any(layer.retired for layer in faulty):
            out.append("  One is a retired baseline this engagement froze with: no operation takes "
                       "it out of this engagement. Create a new engagement.")
        out.append("")
    actions = policy.as_dict()["actions"]

    if action:
        verdict = policy.action_decision(action)
        out.append(f"{action}: {verdict}")
        mentioning = [layer for layer in layers if action in _actions(layer)]
        if mentioning:
            out.append(
                f"  decided by {len(mentioning)} of {len(layers)} active layer(s):"
            )
            for layer in mentioning:
                out.append(
                    f"    {layer.document['actions'][action]:<6} "
                    f"id={layer.id} {layer.layer} v{layer.version} "
                    f"[{layer.scope.upper()}]"
                )
        else:
            out.append(
                "  no active layer mentions it, so it resolves to DENY "
                "(§4.5: silence is not permission)"
            )
        out.append("")

    out.append(f"{len(layers)} active layer(s) apply to this engagement:")
    out.append("")
    for layer in layers:
        marker = layer.scope.upper().ljust(10)
        out.append(
            f"  [{marker}] id={layer.id} {layer.layer} v{layer.version}"
            + (f"  engagement_id={layer.engagement_id}" if layer.engagement_id else "")
            + (f"  customer_id={layer.customer_id}" if layer.scope == "customer" else "")
            + ("  RETIRED since, still in force here (frozen)" if layer.retired else "")
        )
        for problem in layer.problems:
            out.append(f"              NOT VALID: {problem}")
        out.append(f"              {json.dumps(layer.document, sort_keys=True)}")
        if layer.published_by:
            out.append(
                f"              published by {layer.published_by} at {layer.published_at}"
            )
        else:
            # Never blank. A missing attribution and an absent publisher are
            # different things, and conflating them is DEFERRED 11.2's confusion
            # reached from the reporting side.
            out.append(f"              published by: unknown -- {layer.attribution_note}")
        out.append("")

    if not layers:
        out.append("  (none -- every layer resolves to its neutral element, "
                   "and every action to DENY)")
        out.append("")

    out.append("merged effective policy:")
    out.append(f"  actions      {json.dumps(actions, sort_keys=True)}")
    merged = policy.as_dict()
    out.append(f"  data_deny    {merged['data_deny']}")
    out.append(f"  scope_deny   {merged['scope_deny']}")
    out.append(f"  scope_allow  {merged['scope_allow']}")
    out.append(f"  rate_limit   {merged['rate_limit']}")

    if frozen_out:
        out.append("")
        out.append(
            "frozen out (5.20): this engagement froze the global baseline when it was created. "
            "These baseline changes since then are NOT followed -- report only, nothing here "
            "affects a decision:"
        )
        for item in frozen_out:
            state = ("still in force for this engagement (retired since)"
                     if item.still_applied else "NOT in force for this engagement")
            out.append(f"  id={item.id} {item.layer} v{item.version}  "
                       f"{item.change}: {state}")
            out.append(f"              {json.dumps(item.document, sort_keys=True)}")

    if any(layer.is_global for layer in layers):
        out.append("")
        out.append(
            "note: layers marked GLOBAL were published with engagement_id NULL "
            "and apply to every engagement in this database. Nothing expires "
            "them; deactivate_policy_layer retires one."
        )
    return "\n".join(out)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--engagement", required=True,
                        help="engagement id to report for")
    parser.add_argument("--action", default=None,
                        help="highlight which layers decide this action class")
    parser.add_argument("--json", action="store_true", dest="as_json",
                        help="emit the layers and the merged policy as JSON")
    args = parser.parse_args()

    load_dotenv()
    with engagement_scope(args.engagement) as conn:
        layers = list_effective_policy_layers(conn, args.engagement)
        policy = load_effective_policy(conn, args.engagement)
        frozen_out = list_frozen_out_baseline_changes(conn, args.engagement)

    if args.as_json:
        print(json.dumps({
            "engagement_id": args.engagement,
            "layers": [layer.as_dict() for layer in layers],
            "frozen_out": [item.as_dict() for item in frozen_out],
            "effective_policy": policy.as_dict(),
            "action": args.action,
            "action_decision": (
                policy.action_decision(args.action) if args.action else None
            ),
        }, indent=2, default=str))
    else:
        print(render(layers, policy, args.action, frozen_out))

    # Exit non-zero when the named action is not permitted, so this is usable
    # in a shell condition without parsing the output.
    if args.action and policy.action_decision(args.action) != "ALLOW":
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
