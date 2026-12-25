"""Create one engagement of the shadow that is registered (plan item 294): the customer, the scope
objects, the classification row and the policy of ``setup_shadow6``, under a name the registration
has. It does NOT enrol it; that is ``scripts/manage_harness_enrolment.py``'s own step.

    .venv/bin/python -B scripts/shadow_lab/setup_registered.py ENGAGEMENT "<actor>"

The names are ``run_shadow.REGISTERED_ENGAGEMENTS``'s and nothing else, so an engagement that no
registration names cannot be made by it. One that exists is an error and is left as it is: each
observation has a new one.
"""

from __future__ import annotations

import sys
from collections.abc import Sequence
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

from scripts.shadow_lab.setup_shadow6 import METADATA, POLICY, SCOPE  # noqa: E402


def setup(engagement: str, actor: str, registered: Sequence[str]) -> None:
    from control_plane.orchestrator.engagement import create_engagement
    from control_plane.policy.layers import publish_policy_layer
    from control_plane.registry.metadata_registry import register_metadata
    from control_plane.registry.scope_registry import register_scope_object
    from control_plane.state.db import engagement_scope, registry_admin_scope

    if engagement not in registered:
        raise ValueError(f"not an engagement of the registration: {engagement!r}")
    customer = "CUST-TEST" if engagement.startswith("ENG-TEST-") else "CUST-SHADOW-LAB"
    with registry_admin_scope(engagement) as conn:
        create_engagement(conn, engagement_id=engagement, customer_id=customer, actor=actor)
        for end, kind, value, actions in SCOPE:
            register_scope_object(
                conn, engagement_id=engagement, actor=actor, type=kind, value=value,
                scope_object_id=f"{engagement.replace('ENG-', 'SCOPE-', 1)}-{end}",
                allowed_actions=list(actions))
        register_metadata(conn, engagement_id=engagement, actor=actor,
                          asset_id=engagement.replace("ENG-", "ASSET-", 1), **METADATA)
    with engagement_scope(engagement) as conn:
        publish_policy_layer(conn, engagement_id=engagement, layer="engagement", version=1,
                             document=POLICY, actor=actor, scoped_to_engagement=True)


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if len(args) != 2:
        print("usage: setup_registered.py ENGAGEMENT ACTOR", file=sys.stderr)
        return 2
    from control_plane.config import load_dotenv
    from scripts import run_shadow
    load_dotenv()
    try:
        setup(*args, registered=run_shadow.registered().engagements or ())
    except ValueError as exc:
        print(f"refused: {exc}", file=sys.stderr)
        return 1
    print(f"created {args[0]}, not enrolled")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
