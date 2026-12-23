"""One egress proxy for one tool run (D69-TOOLS T2, plan item 274).

:class:`RunProxy` is what a caller of ``propose_action`` hands in when it wants the pipeline to run
the proxy itself: the two networks, and nothing about authorization. What the proxy lets through is
read from the issued capability (``grant_from_capability``): its host, its port, the adapter's one
method, one request.

:func:`proxied_plan` is the proxy's whole life. ``dispatch_scan`` enters it *after* the run row is
committed, so a proxy always carries the id of a run the database knows: a process that dies here
leaves something the reconciler can name and remove. Everything before that (a dedup hit, a lost
claim, a revoked capability, a spent budget) starts no proxy.

A proxy that does not start is a run that did not start: the tool had not been asked for, so every
failure up to there is a :class:`~tool_gateway.sandbox.NotStarted`, with the codes that exist. On
the way out, however the run ended, the proxy's container and the tool-side network are removed, and
then *looked for*: neither removal reports its own failure. What is still there is audited
(``egress_proxy.cleanup_failed``) and does not change the run's result. The target-side network is
left: it is the authorized range's, shared with that range's scans and its targets.
"""

from __future__ import annotations

import ipaddress
import logging
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass, replace
from typing import Any

from control_plane.audit.logger import AuditWriteError, record_audit
from tool_gateway.egress_proxy import grant_from_capability
from tool_gateway.sandbox import NotStarted

logger = logging.getLogger(__name__)

STARTED_EVENT = "egress_proxy.started"
CLEANUP_FAILED_EVENT = "egress_proxy.cleanup_failed"
PROXY_NOT_REMOVED = "egress_proxy_not_removed"
NETWORK_NOT_REMOVED = "tool_network_not_removed"


@dataclass(frozen=True)
class RunProxy:
    """The two networks of a run's own proxy, one IPv4 block each, that do not overlap."""

    tool_network: str
    target_network: str

    def __post_init__(self) -> None:
        tool, target = (ipaddress.IPv4Network(block)
                        for block in (self.tool_network, self.target_network))
        if tool.overlaps(target):
            raise ValueError("the tool-side and the target-side network overlap")


def _same_but_for_the_proxy(first: Any, real: Any, url: str) -> bool:
    """Whether ``real`` is ``first`` with ``--proxy url`` in its command and nothing else new."""
    command = list(real.command)
    if "--proxy" not in command:
        return False
    at = command.index("--proxy")
    if command[at + 1:at + 2] != [url]:
        return False
    del command[at:at + 2]
    return replace(real, command=first.command, proxy_url=first.proxy_url) == first \
        and command == list(first.command)


def _clean_up(sandbox: Any, networks: RunProxy, *, engagement_id: str, actor: str,
              run_id: str) -> None:
    """Remove the run's proxy and its tool-side network, look, and say what is left."""
    left = [PROXY_NOT_REMOVED, NETWORK_NOT_REMOVED]
    try:
        if sandbox.remove_run_proxy(run_id):
            left.remove(PROXY_NOT_REMOVED)
        sandbox.remove_network([networks.tool_network])
        if sandbox.network_absent([networks.tool_network]):
            left.remove(NETWORK_NOT_REMOVED)
    except Exception:
        # Never in place of the run's own outcome: what was not seen gone is reported as left.
        logger.exception("run %s: the clean-up itself failed", run_id)
    if not left:
        return
    logger.error("run %s: %s", run_id, ", ".join(left))
    try:
        record_audit(
            engagement_id=engagement_id, actor=actor, event_type=CLEANUP_FAILED_EVENT,
            subject_type="tool_run", subject_id=run_id, reasons=tuple(left),
            payload={"tool_network": networks.tool_network})
    except AuditWriteError:
        # The run's own result still has to be recorded; the log line above is what is left.
        logger.exception("run %s: the clean-up failure was not audited", run_id)


@contextmanager
def proxied_plan(
    sandbox: Any, networks: RunProxy, *, capability: Any, adapter: Any, plan: Any, target: str,
    build_kwargs: Mapping[str, Any], engagement_id: str, actor: str, run_id: str,
) -> Iterator[Any]:
    """The plan to run, through a proxy of its own that is gone when the block ends."""
    try:
        try:
            grant = grant_from_capability(capability, methods=(adapter.METHOD,))
            if (grant.host, grant.port, grant.max_requests) != (plan.host, plan.port, 1):
                raise NotStarted("the capability does not grant exactly the planned request")
            endpoint = sandbox.start_egress_proxy(
                grant={"capability_id": grant.capability_id, "host": grant.host,
                       "port": grant.port, "methods": sorted(grant.methods),
                       "max_requests": grant.max_requests},
                tool_side=[networks.tool_network], target_side=[networks.target_network],
                run_id=run_id, engagement_id=engagement_id)
            real = adapter.build_plan(target=target, **build_kwargs, proxy_url=endpoint.url)
            if not _same_but_for_the_proxy(plan, real, endpoint.url):
                raise NotStarted("the plan with the proxy is not the plan that was recorded")
            record_audit(
                engagement_id=engagement_id, actor=actor, event_type=STARTED_EVENT,
                subject_type="tool_run", subject_id=run_id,
                payload={"capability_id": grant.capability_id, "host": grant.host,
                         "port": grant.port, "methods": sorted(grant.methods),
                         "max_requests": grant.max_requests, "command": list(real.command),
                         "tool_network": networks.tool_network,
                         "target_network": networks.target_network})
        except NotStarted:
            raise
        except Exception as exc:
            # Whatever it was, the tool's container had not been asked for.
            raise NotStarted(f"the run's egress proxy did not start: {exc}") from exc
        yield real
    finally:
        _clean_up(sandbox, networks, engagement_id=engagement_id, actor=actor, run_id=run_id)
