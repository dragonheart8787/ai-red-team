"""Create the engagement of the fifth laboratory shadow (plan item 283): its customer, its three
scope objects, its one classification row and its policy. It does NOT enrol it; that is
``scripts/manage_harness_enrolment.py``'s own step.

    .venv/bin/python -B scripts/shadow_lab/setup_shadow5.py ENG-SHADOW-LAB-5 "<actor>"

For the shadow's own name it is run once, after the review layer has written 「可以執行」. The only
other names it takes are ENG-TEST-*, for the rehearsals and the tests. An engagement that exists is
an error and is left as it is.
"""

from __future__ import annotations

import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

ENGAGEMENT = "ENG-SHADOW-LAB-5"
IP, NAME, NET = "10.82.0.10", "inventory.lab.cyberorch.test", "10.82.0.0/24"
ON_NET = ("network.scan", "network.recon", "web.get", "http.fingerprint")
#: (the end of the id, type, value, allowed actions). The ip allows nothing: it says that a person
#: registered this very address (plan item 281).
SCOPE = (("NET", "cidr", NET, ON_NET), ("NAME", "fqdn", NAME, ("dns.resolve",)),
         ("IP", "ip", IP, ()))
#: Without this row every web.get of the address waits for a person
#: (``unknown_classification_for_action_class``).
METADATA = {"identity_type": "ip", "identity_value": IP, "authority": "AUTHORITATIVE",
            "source": "operator_declared", "resource_class": ["network_host"],
            "data_class": ["network_service"]}
POLICY = {"actions": dict.fromkeys((*ON_NET, "dns.resolve"), "ALLOW")}


def setup(engagement: str, actor: str) -> None:
    from control_plane.orchestrator.engagement import create_engagement
    from control_plane.policy.layers import publish_policy_layer
    from control_plane.registry.metadata_registry import register_metadata
    from control_plane.registry.scope_registry import register_scope_object
    from control_plane.state.db import engagement_scope, registry_admin_scope

    if engagement == ENGAGEMENT:
        customer = "CUST-SHADOW-LAB"
    elif engagement.startswith("ENG-TEST-"):
        customer = "CUST-TEST"
    else:
        raise ValueError(f"not a name this script is for: {engagement!r}")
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
        print("usage: setup_shadow5.py ENGAGEMENT ACTOR", file=sys.stderr)
        return 2
    from control_plane.config import load_dotenv
    load_dotenv()
    setup(*args)
    print(f"created {args[0]}, not enrolled")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
