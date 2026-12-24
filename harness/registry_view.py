"""The harness's read-only view of the Scope Registry (D69 H2).

Thin on purpose. ``list_scope_objects`` already returns only the live scope objects of the
caller's engagement -- row-level security confines it -- so the only thing this adds is the
allowlist filter. The pure function it delegates to is what the tests exercise; this
module exists so that the one place the harness reads the registry is a named one, and so
that the harness never queries it from inside a role.

Nothing here writes. Registering a scope object needs the Engagement Manager's role, which
the harness does not have and must not acquire.
"""

from __future__ import annotations

from sqlalchemy import Connection

from agents.llm.worker_base import ScopeCandidate
from control_plane.registry.scope_registry import list_scope_objects
from harness.action_allowlist import candidates_from_scope_objects


def candidates_from_registry(
    conn: Connection, *, optional: tuple[str, ...] = (), web_ports: tuple[int, ...] = (),
) -> tuple[ScopeCandidate, ...]:
    """The live scope objects of the current engagement, filtered to the allowlist and the
    optional actions this run turned on (none by default; D69-TOOLS T1, plan item 269), web.get
    with the ports it may name."""
    if optional:
        return candidates_from_scope_objects(list_scope_objects(conn), optional=optional,
                                             web_ports=web_ports)
    return candidates_from_scope_objects(list_scope_objects(conn))


#: The types an exact target may have (plan item 281): one host each.
EXACT_TARGET_TYPES = ("ip", "fqdn")


def exact_targets_from_registry(conn: Connection) -> tuple[tuple[str, str], ...]:
    """The canonical ``(type, value)`` of the engagement's live scope objects that name one host:
    type ip, or fqdn without a wildcard, whatever actions they allow (plan item 281).

    For ``discovery`` and nothing else: a target a person registered by hand is not introduced by
    a text that names it, as ``control_plane.api.discovery_history`` judges from the same rows. It
    offers nothing to a model and authorizes nothing. Live means what ``list_scope_objects`` means
    by it. A failed read is raised: an empty tuple only ever means there is none."""
    return tuple((so.type, so.value) for so in list_scope_objects(conn)
                 if so.type in EXACT_TARGET_TYPES and not so.value.startswith("*."))
