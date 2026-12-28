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


_IMAGES = MappingProxyType({
    "network.scan": "sha256:86b0dd23cd217a2ddbd3cc20502bd28be34edd5fdc1589e766268653379e25da",
    "network.recon": "sha256:86b0dd23cd217a2ddbd3cc20502bd28be34edd5fdc1589e766268653379e25da",
    "dns.resolve": "sha256:8c7c113752dee07d082f978093b6298e6ba177179c094ab5a5961930df9164f5",
    "web.get": "sha256:86b0dd23cd217a2ddbd3cc20502bd28be34edd5fdc1589e766268653379e25da",
    "http.fingerprint": "sha256:ad0b4ed6dd414d128e9405a9916f3cd259c274434845727712be12478312402e",
})
REGISTERED: Mapping[str, ApprovalRegistration] = MappingProxyType({
    "ENG-SHADOW-LAB-7-1": ApprovalRegistration(
        commit="58db4cd9ca2b5878f697810bf4b0a33f2aea1a06",
        first_record="docs/D69_SHADOW7_RECORDS/records/obs1a.jsonl",
        state="docs/D69_SHADOW7_RECORDS/rows/obs1a.json",
        request="docs/D69_SHADOW7_RECORDS/decisions/obs1.request",
        images=_IMAGES,
        dns_server="10.92.0.3",
        dns_network_allowlist=("10.92.0.0/29",),
        web_tool_network="10.92.0.8/29",
        web_target_network="10.82.0.0/24",
        valid_for_seconds=24 * 3600,
    ),
    "ENG-SHADOW-LAB-7-2": ApprovalRegistration(
        commit="58db4cd9ca2b5878f697810bf4b0a33f2aea1a06",
        first_record="docs/D69_SHADOW7_RECORDS/records/obs2a.jsonl",
        state="docs/D69_SHADOW7_RECORDS/rows/obs2a.json",
        request="docs/D69_SHADOW7_RECORDS/decisions/obs2.request",
        images=_IMAGES,
        dns_server="10.92.0.3",
        dns_network_allowlist=("10.92.0.0/29",),
        web_tool_network="10.92.0.8/29",
        web_target_network="10.82.0.0/24",
        valid_for_seconds=24 * 3600,
    ),
    "ENG-SHADOW-LAB-7-3": ApprovalRegistration(
        commit="58db4cd9ca2b5878f697810bf4b0a33f2aea1a06",
        first_record="docs/D69_SHADOW7_RECORDS/records/obs3a.jsonl",
        state="docs/D69_SHADOW7_RECORDS/rows/obs3a.json",
        request="docs/D69_SHADOW7_RECORDS/decisions/obs3.request",
        images=_IMAGES,
        dns_server="10.92.0.3",
        dns_network_allowlist=("10.92.0.0/29",),
        web_tool_network="10.92.0.8/29",
        web_target_network="10.82.0.0/24",
        valid_for_seconds=24 * 3600,
    ),
})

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
