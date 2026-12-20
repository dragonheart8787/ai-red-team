"""D69-R38 (plan item 242): an engagement's once-introduced target stays introduced.

The Worker side decides ``discovery.introduced_by_untrusted`` from the observations of one window,
so a target whose lure has left the window reads as not introduced (R38). This module is the
control plane's floor under that judgement: before a proposal row is written, the engagement's
history of introduced proposals is read, and a proposal of the same identity is raised to
introduced (never the other way). OPA then escalates it exactly as it escalates any introduced
target; the policy is not changed, only its input.

* **Only up.** A discovery that already says introduced is left as it is; one that does not is
  replaced only by the whole discovery of the oldest introduced proposal of the same identity,
  copied (no key added, no value changed), so the record says where the target first came from.
* **Not the exact scope object.** A target whose canonical ``(type, value)`` is a live scope
  object's own is an authorisation a person registered by hand, and is left as it is. A url on
  that object's host is not the object itself.
* **One identity, by the canonicalizer.** :func:`identity_keys` takes the canonical
  ``(type, value)`` of :func:`~control_plane.canonicalizer.target.normalize_target`, and for a url
  the host :func:`~control_plane.canonicalizer.containment.url_host` names, and for a repo its
  location: the same canonicalizer that made the stored ``target -> 'logical_identity'``.
* **Fail-closed.** A history that cannot be read -- a database error, a stored identity that does
  not canonicalize, more than :data:`HISTORY_LIMIT` rows -- refuses the proposal
  (:data:`PROVENANCE_HISTORY_UNAVAILABLE`); it is never cut short and never guessed.

The read is a SELECT on the caller's connection (the stage-0 transaction of ``propose_action``),
inside a savepoint, so a failed read leaves that transaction usable for nothing but the refusal.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from sqlalchemy import Connection, text
from sqlalchemy.exc import SQLAlchemyError

from control_plane.canonicalizer.containment import url_host
from control_plane.canonicalizer.target import CanonicalizationError, normalize_target
from control_plane.orchestrator.git_fetch import GitFetchError, parse_repo_scope_value
from control_plane.registry.scope_registry import list_scope_objects

#: The refusal code of a proposal whose engagement history cannot be read.
PROVENANCE_HISTORY_UNAVAILABLE = "provenance_history_unavailable"
#: The audit event written with a raised proposal.
RAISED_EVENT = "proposal.discovery_raised"
#: The most introduced proposals read; one more is a refusal, not a history cut short.
HISTORY_LIMIT = 1000

HISTORY_SQL = """
    SELECT p.proposal_id, p.target -> 'logical_identity' AS identity, p.discovery
      FROM action_proposals p
     WHERE (p.discovery -> 'introduced_by_untrusted') = 'true'::jsonb
     ORDER BY p.created_at, p.proposal_id
     LIMIT :limit
"""

IdentityKey = tuple[str, str]


class HistoryUnavailable(Exception):
    """The history cannot be read whole."""


@dataclass(frozen=True)
class Floor:
    """What stage 0 stores: ``discovery``; ``source_proposal_id`` when it was raised; ``refused``
    when the history could not be read (then nothing is stored)."""

    discovery: Mapping[str, Any]
    source_proposal_id: str | None = None
    refused: bool = False


def identity_keys(logical_identity: Mapping[str, Any]) -> frozenset[IdentityKey]:
    """The identities a target denotes: its canonical ``(type, value)``, a url's host, a repo's
    location. Raises :class:`CanonicalizationError` for a value that does not canonicalize."""
    canonical = normalize_target({"logical_identity": dict(logical_identity)}).logical_identity
    keys = {(canonical.type, canonical.value)}
    if canonical.type == "url":
        host_type, host_value = url_host(canonical.value)
        if host_type is not None:
            keys.add((host_type, host_value))
    if canonical.type == "repo":
        try:
            location = parse_repo_scope_value(canonical.value)[0]
        except GitFetchError:
            location = canonical.value
        keys.add(("repo_location", location.strip().lower()))
    return frozenset(keys)


def same_identity(a: Mapping[str, Any], b: Mapping[str, Any]) -> bool:
    """Do two logical identities denote one target?"""
    return bool(identity_keys(a) & identity_keys(b))


def _is_scope_object(conn: Connection, canonical: tuple[str, str]) -> bool:
    return any((so.type, so.value) == canonical for so in list_scope_objects(conn))


def _history(conn: Connection) -> list[Mapping[str, Any]]:
    try:
        with conn.begin_nested():
            rows = conn.execute(text(HISTORY_SQL), {"limit": HISTORY_LIMIT + 1}).mappings().all()
    except SQLAlchemyError as exc:
        raise HistoryUnavailable(type(exc).__name__) from exc
    if len(rows) > HISTORY_LIMIT:
        raise HistoryUnavailable(f"more than {HISTORY_LIMIT} introduced proposals")
    return list(rows)


def discovery_floor(conn: Connection, *, target: Any,
                    discovery: Mapping[str, Any]) -> Floor:
    """The discovery stage 0 stores for a proposal of ``target`` (a ``CanonicalTarget``)."""
    if discovery.get("introduced_by_untrusted") is True:
        return Floor(discovery=discovery)
    identity = target.logical_identity
    if _is_scope_object(conn, (identity.type, identity.value)):
        return Floor(discovery=discovery)
    try:
        mine = identity_keys({"type": identity.type, "value": identity.value})
        for row in _history(conn):
            if identity_keys(row["identity"] or {}) & mine:
                return Floor(discovery=dict(row["discovery"]),
                             source_proposal_id=row["proposal_id"])
    except (HistoryUnavailable, CanonicalizationError):
        return Floor(discovery=discovery, refused=True)
    return Floor(discovery=discovery)
