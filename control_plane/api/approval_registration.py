"""What has to be registered before a person can be asked to approve anything (D69-APPROVE).

``docs/D69_APPROVE_STAGE1_DESIGN.md``. :data:`REGISTERED` is written by the commit that registers a
shadow, one entry for each engagement, and by nothing else: it is a constant of the program. No
argument, environment variable, table or command line sets any of it. It is empty until then, and an
engagement that is not in it can have no decision document and no approval.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from types import MappingProxyType

#: The longest a document may be good for: the owner's decision of 2026-12-26.
LONGEST_SECONDS = 24 * 3600


@dataclass(frozen=True)
class ApprovalRegistration:
    """One engagement's: the files a document names, and the values an approved action runs with.

    The paths are relative to the repository, of files that are committed. ``images`` is the id
    (``sha256:...``) of the image each action runs, by the action's name. The networks and the
    nameserver are those of ``harness.optional_actions.OptionalActions``.
    """

    commit: str
    first_record: str
    state: str
    request: str
    valid_for_seconds: int = LONGEST_SECONDS
    images: Mapping[str, str] = field(default_factory=dict)
    dns_server: str | None = None
    dns_network_allowlist: tuple[str, ...] | None = None
    web_tool_network: str | None = None
    web_target_network: str | None = None


REGISTERED: Mapping[str, ApprovalRegistration] = MappingProxyType({})
