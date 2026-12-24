"""A target as a run's record names it: the host and the port, and the path apart (plan item 281).

From T2 on (plan item 274) a proposal's target has a path, which a model wrote, and
``CanonicalTarget.normalized`` ends with it; plan item 233 rules that no text of a model's is in a
record line. :func:`split_target` gives the part a record writes and the path beside it, and the
record writes a reference for the path (:class:`PathRefs`); the path itself stays in the database.
"""

from __future__ import annotations

from collections.abc import Mapping
from urllib.parse import urlsplit

from control_plane.canonicalizer.target import CanonicalizationError, normalize_target

#: The types whose canonical value is a host or a range of them, and nothing else.
HOST_TYPES = ("ip", "fqdn", "cidr")


def split_target(target: object) -> tuple[str | None, str | None]:
    """``(<type>:<host>[:<port>], path)`` of a target, ``(None, None)`` when the canonicalizer
    refuses it.

    A url is ``url:<scheme>://<host>:<port>``, its path apart. Any other type (repo, ad_domain) is
    an identifier the canonicalizer takes as it is written: the first is the type alone, and the
    whole value is the second, so that it is referred to and never written.
    """
    if not isinstance(target, Mapping):
        return None, None
    try:
        canonical = normalize_target(target)
    except (CanonicalizationError, TypeError, ValueError, AttributeError):
        return None, None
    identity, path = canonical.logical_identity, canonical.path
    port = "" if canonical.port is None else f":{canonical.port}"
    if identity.type in HOST_TYPES:
        return f"{identity.type}:{identity.value}{port}", path
    if identity.type == "url":
        parts = urlsplit(identity.value)
        host = parts.hostname or ""
        host = f"[{host}]" if ":" in host else host
        return f"url:{parts.scheme}://{host}{port}", path
    return identity.type, identity.value


class PathRefs:
    """One run's references: ``path1`` for the first path its record had to name, ``path2`` for
    the next new one. The same path has the same reference in the whole record.

    Between two runs there is no relation: each counts from 1. A path is followed from one record to
    another, or to the Supervisor's ledger (whose ``p1``, ``p2`` are other references), through the
    database: a proposal line has the ``proposal_id`` whose ``action_proposals.target`` holds the
    path.
    """

    def __init__(self) -> None:
        self._refs: dict[str, str] = {}

    def ref(self, path: str) -> str:
        return self._refs.setdefault(path, f"path{len(self._refs) + 1}")

    def named(self, target: str | None, path: str | None) -> dict[str, str | None]:
        """A line's ``target``, and ``path_ref`` when there is a path."""
        return {"target": target, **({} if path is None else {"path_ref": self.ref(path)})}
