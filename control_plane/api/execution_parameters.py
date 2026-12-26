"""What an action is run with, by the values that are registered: one function for both routes
(D69-APPROVE, ``docs/D69_APPROVE_STAGE1_DESIGN.md`` section 8).

``harness.loop_adapter`` proposes with it (the policy's ALLOW), and ``approved_dispatch`` runs with
it what a person approved, in the image whose id was signed for (:func:`sandbox_of_image`).
``values`` is the run's ``harness.optional_actions.OptionalActions``, or the engagement's
``approval_registration.ApprovalRegistration``: the fields have the same names.
"""

from __future__ import annotations

import copy
from typing import Any

from control_plane.orchestrator.dispatch import FINGERPRINT_SOURCE_ACTION as WEB_GET
from control_plane.orchestrator.run_proxy import RunProxy
from tool_gateway import registry
from tool_gateway.adapters.whatweb import ACTION as HTTP_FINGERPRINT
from tool_gateway.sandbox import DockerSandbox

DNS_RESOLVE = "dns.resolve"
#: The actions whose networks are registered values and never the caller's.
REGISTERED_VALUES = (DNS_RESOLVE, WEB_GET, HTTP_FINGERPRINT)


def sandbox_for_action(action: str, sandbox: object) -> object:
    """``sandbox``, running ``action``'s own image when its adapter names one.

    Only a :class:`~tool_gateway.sandbox.DockerSandbox` has an image to choose; it is copied, never
    changed. A stand-in (a test's, the simulation's) is returned as it is, and so is a
    ``DockerSandbox`` for an adapter with no ``IMAGE`` (nmap)."""
    image = getattr(registry.adapter_for(action), "IMAGE", None)
    if image is None or not isinstance(sandbox, DockerSandbox) or sandbox.image == image:
        return sandbox
    chosen = copy.copy(sandbox)
    chosen.image = image
    return chosen


def sandbox_of_image(image: str, sandbox: object) -> object:
    """``sandbox`` running exactly this image, for what a person approved (D69-APPROVE): the id that
    was signed for and not the name it had, which may be another image's by now. No sandbox is a
    ``DockerSandbox``, as where it is dispatched; a stand-in is returned as it is."""
    if sandbox is None:
        sandbox = DockerSandbox()
    if not isinstance(sandbox, DockerSandbox):
        return sandbox
    pinned = copy.copy(sandbox)
    pinned.image = image
    return pinned


def parameters_for(action: str, *, sandbox: object, values: Any) -> dict[str, Any]:
    """The sandbox and, for an action of :data:`REGISTERED_VALUES`, its networks, as the keyword
    arguments of ``propose_action``: the nameserver's block for dns.resolve, a proxy of the run's
    own for web.get, nothing for http.fingerprint (its container has no network). Any other action
    gets the sandbox as it is, and its network is derived from its scope object where it runs."""
    if action not in REGISTERED_VALUES:
        return {"sandbox": sandbox}
    given: dict[str, Any] = {"sandbox": sandbox_for_action(action, sandbox)}
    if action == DNS_RESOLVE:
        given["network_allowlist"] = list(values.dns_network_allowlist)
    if action == WEB_GET:
        given["egress_proxy"] = RunProxy(tool_network=values.web_tool_network,
                                         target_network=values.web_target_network)
    return given
