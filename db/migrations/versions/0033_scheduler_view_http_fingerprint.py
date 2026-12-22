"""scheduler_proposals lists http.fingerprint (recon batch 2, plan item 265).

The same migration 0032 was for dns.resolve: 0019 wrote ``tool_gateway.registry.ADAPTERS``'s
actions into the view, and a new adapter needs a migration that replaces it
(tests/test_scheduler_roles.py::test_the_views_registered_actions_are_the_registrys_adapters).
Recon batch 2 registers http.fingerprint (whatweb), so the view is rebuilt with 0032's definition,
word for word, and one more action in the list. Nothing else changes -- the columns,
``security_barrier``, the grant to scheduler_reader (CREATE OR REPLACE keeps it). The scheduler
still does not dispatch http.fingerprint: ``control_plane.scheduler.vocab.SUPPORTED_ACTIONS`` is
not changed; the view only stops reading an http.fingerprint proposal as ``other``.

Downgrade puts back 0032's list exactly.
"""

from alembic import op

revision = "0033"
down_revision = "0032"
branch_labels = None
depends_on = None

#: 0032's REGISTERED_ACTIONS, as it was written there.
ACTIONS_0032 = (
    "network.scan", "network.recon", "web.get", "web.post", "web.render",
    "ad.collect", "code.scan", "code.secrets", "dns.resolve",
)
#: ``tool_gateway.registry.ADAPTERS`` at the time of writing.
REGISTERED_ACTIONS = (*ACTIONS_0032, "http.fingerprint")


def _in(values) -> str:
    return ", ".join(f"'{v}'" for v in values)


def _view(actions) -> str:
    return f"""
        CREATE OR REPLACE VIEW scheduler_proposals WITH (security_barrier = true) AS
        SELECT proposal_id, engagement_id, pipeline_stage, stage_updated_at,
               CASE WHEN action IN ({_in(actions)}) THEN action
                    ELSE 'other' END AS action_class
        FROM action_proposals;
    """


def upgrade() -> None:
    op.execute(_view(REGISTERED_ACTIONS))


def downgrade() -> None:
    op.execute(_view(ACTIONS_0032))
