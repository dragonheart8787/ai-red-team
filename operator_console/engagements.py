"""The simulation engagement (D69-UI-1, plan item 224, item (5)).

Made with the functions the laboratory engagements were made with (plan items 198, 216, 167):
``create_engagement`` and ``register_scope_object`` on a ``registry_admin_scope`` connection and
``publish_policy_layer`` on an ``engagement_scope`` connection. Everything but the id is fixed:
the customer, the scope object (cidr 10.82.0.0/24) and the policy. With no global baseline in force
``create_engagement`` refuses (:class:`NoBaselinePublished`); nothing here publishes one, because
``scripts/manage_global_policy.py`` is the only way to (and stays a CLI).
"""

from __future__ import annotations

import re
import secrets

from control_plane.orchestrator.engagement import NoBaselinePublished, create_engagement
from control_plane.policy.layers import publish_policy_layer
from control_plane.registry.scope_registry import register_scope_object
from control_plane.state.db import engagement_scope, registry_admin_scope

__all__ = ["ACTOR", "ENGAGEMENT_ID", "NoBaselinePublished", "create_simulation_engagement"]

ACTOR = "operator-ui"
CUSTOMER = "CUST-SIM"
CIDR = "10.82.0.0/24"
ACTIONS = ("network.scan", "network.recon")
POLICY = {"actions": {"network.scan": "ALLOW", "network.recon": "ALLOW"}}
#: The only form of simulation engagement id; every route and the runner check it.
ENGAGEMENT_ID = re.compile(r"ENG-SIM-[0-9a-f]{12}")


def create_simulation_engagement() -> dict[str, str]:
    """Make one simulation engagement and say what it is. Raises ``NoBaselinePublished``."""
    engagement_id = f"ENG-SIM-{secrets.token_hex(6)}"
    scope_object_id = f"SCOPE-SIM-{secrets.token_hex(4)}"
    with registry_admin_scope(engagement_id) as conn:
        create_engagement(conn, engagement_id=engagement_id, customer_id=CUSTOMER, actor=ACTOR)
        register_scope_object(
            conn, engagement_id=engagement_id, scope_object_id=scope_object_id, type="cidr",
            value=CIDR, allowed_actions=list(ACTIONS), actor=ACTOR)
    with engagement_scope(engagement_id) as conn:
        publish_policy_layer(
            conn, engagement_id=engagement_id, layer="engagement", version=1, document=POLICY,
            actor=ACTOR, scoped_to_engagement=True)
    return {"engagement_id": engagement_id, "customer_id": CUSTOMER,
            "scope_object_id": scope_object_id}
