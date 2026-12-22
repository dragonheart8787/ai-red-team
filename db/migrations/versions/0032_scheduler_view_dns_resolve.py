"""scheduler_proposals lists dns.resolve (recon batch 1, plan item 261).

0019 wrote ``tool_gateway.registry.ADAPTERS``'s actions into the view, and said: "A new adapter
needs a migration that replaces this view; the test that compares the two is what makes that
visible" (tests/test_scheduler_roles.py::test_the_views_registered_actions_are_the_registrys_
adapters). Recon batch 1 registers dns.resolve (dnsx), so this is that migration: the view is
rebuilt with 0019's definition, word for word, and one more action in the list. Nothing else
changes -- the columns, ``security_barrier``, the grant to scheduler_reader (CREATE OR REPLACE
keeps it). The scheduler still does not dispatch dns.resolve: that is
``control_plane.scheduler.vocab.SUPPORTED_ACTIONS``, which is not changed; the view only stops
reading a dns.resolve proposal as ``other``.

Downgrade puts back 0019's list exactly.
"""

from alembic import op

revision = "0032"
down_revision = "0031"
branch_labels = None
depends_on = None

#: 0019's REGISTERED_ACTIONS, as it was written there.
ACTIONS_0019 = (
    "network.scan", "network.recon", "web.get", "web.post", "web.render",
    "ad.collect", "code.scan", "code.secrets",
)
#: ``tool_gateway.registry.ADAPTERS`` at the time of writing.
REGISTERED_ACTIONS = (*ACTIONS_0019, "dns.resolve")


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
    op.execute(_view(ACTIONS_0019))
