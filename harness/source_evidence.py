"""Which web.get evidence an ``http.fingerprint`` reads: the harness's choice (D69-TOOLS T3).

Plan item 279. The model proposes a port and a path, never an evidence id: a proposal's own
``source_evidence_id`` is dropped, and :func:`resolve_source_evidence` looks for the newest answer
of the same URL in the same engagement. A source is a ``web.get`` run that succeeded, whose output
was not truncated, and whose view does not say that the egress proxy answered (R47, plan item 276;
such a run is FAILED already, this is the second check of the same thing). None found is None, and
nothing is proposed.

This chooses; it does not authorize. ``dispatch.fingerprint_source`` asks everything again of the
id it is given, and more: the raw artifact's sha256, and that the response is not one the proxy
wrote. Evidence from before R47 may hold a 502 of the proxy's recorded as a success, with no mark;
it can be chosen here, and is refused there by the proxy's own Server header.

:func:`source_of` opens a connection of its own, bound to the one engagement (row-level security:
no other engagement's evidence is visible to it) and read-only, as ``task_ledger.ledger_of`` does.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from sqlalchemy import Connection, text

from control_plane.canonicalizer.target import CanonicalizationError, normalize_target
from control_plane.orchestrator.dispatch import (
    FINGERPRINT_SOURCE_ACTION,
    OUTPUT_TRUNCATED,
    SUCCEEDED,
)
from control_plane.state.db import engagement_scope
from harness.task_ledger import READ_ONLY_SQL
from tool_gateway.adapters import whatweb
from tool_gateway.adapters._http import PROXY_ANSWER_KEY, AdapterError

_NEWEST_SQL = f"""
    SELECT e.evidence_id
    FROM evidence e
    JOIN tool_runs r ON r.run_id = e.run_id AND r.engagement_id = e.engagement_id
    JOIN capabilities c ON c.capability_id = r.capability_id
    WHERE c.action = :action
      AND r.status = :succeeded
      AND r.normalized_params ->> 'url' = :url
      AND COALESCE(e.derived_view -> '{OUTPUT_TRUNCATED}', 'false'::jsonb) = 'false'::jsonb
      AND (e.derived_view -> '{PROXY_ANSWER_KEY}') IS NULL
    ORDER BY e.created_at DESC, e.evidence_id DESC
    LIMIT 1
"""


def request_url(*, target_type: object, target_value: object, port: object,
                path: object) -> str | None:
    """The URL a web.get of this target, port and path has recorded; None when there is none."""
    try:
        target = normalize_target(
            {"logical_identity": {"type": target_type, "value": target_value}})
        return whatweb.target_url({"port": port, "path": path}, target.logical_identity.value)
    except (CanonicalizationError, AdapterError, TypeError, ValueError, AttributeError):
        return None


def resolve_source_evidence(conn: Connection, *, target_type: object, target_value: object,
                            port: object, path: object) -> str | None:
    """The newest usable web.get evidence of the same URL in ``conn``'s engagement, or None."""
    url = request_url(target_type=target_type, target_value=target_value, port=port, path=path)
    if url is None:
        return None
    return conn.execute(text(_NEWEST_SQL), {
        "action": FINGERPRINT_SOURCE_ACTION, "succeeded": SUCCEEDED, "url": url,
    }).scalar_one_or_none()


def source_of(engagement_id: str, target: Mapping[str, Any]) -> str | None:
    """:func:`resolve_source_evidence` for a proposal's target, on a read-only connection of its
    own bound to ``engagement_id``."""
    identity = target.get("logical_identity")
    identity = identity if isinstance(identity, Mapping) else {}
    with engagement_scope(engagement_id) as conn:
        conn.execute(text(READ_ONLY_SQL))
        return resolve_source_evidence(
            conn, target_type=identity.get("type"), target_value=identity.get("value"),
            port=target.get("port"), path=target.get("path"))
