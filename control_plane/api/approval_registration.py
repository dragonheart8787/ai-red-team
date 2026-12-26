"""What has to be registered before a person can be asked to approve anything (D69-APPROVE).

``docs/D69_APPROVE_STAGE1_DESIGN.md``. :data:`REGISTERED` is written by the commit that registers a
shadow, one entry for each engagement, and by nothing else: it is a constant of the program. No
argument, environment variable, table or command line sets any of it. It is empty until then, and an
engagement that is not in it can have no decision document and no approval.
"""

from __future__ import annotations

import re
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

_REQUEST = ".request"


def request_problem(request: str) -> str | None:
    """Why a registered request's path is not one the other paths can be made of, or None."""
    if not re.fullmatch(r"[^\s]+/[^/\s]+\.request", request):
        return f"{request} is not a path of the form DIRECTORY/NAME.request"
    return None


def pasted_paths(registration: ApprovalRegistration) -> tuple[str, str]:
    """The committed files of what the owner pasted back: the decision lines, the signature."""
    stem = registration.request.removesuffix(_REQUEST)
    return f"{stem}.decisions", f"{stem}.decision.sig"


def execution_record(registration: ApprovalRegistration, number: int = 1) -> str:
    """The record of ``scripts/run_approved.py``, beside the request: the first, or the
    ``number``-th that goes on."""
    stem = registration.request.removesuffix(_REQUEST)
    return f"{stem}.approved{'' if number == 1 else f'-{number}'}.jsonl"
