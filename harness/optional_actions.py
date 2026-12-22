"""The optional actions a run is started with, and what the harness gives them (D69-TOOLS T1).

Plan item 269. ``harness.action_allowlist.OPTIONAL_ACTIONS`` is the closed set of names; an
:class:`OptionalActions` is one run's choice from it and the values the chosen actions need. It
comes from ``scripts/run_shadow.py``'s registration constants through ``run_harness.main``'s
``optional_actions``; no command line, environment variable, table or model reply sets any of it.
:data:`OFF`, the default, is nothing turned on.

``dns.resolve`` needs two values, and has no default for either:

* ``dns_server``: the one nameserver dnsx asks. :class:`harness.loop_adapter.LoopAdapter` writes it
  into the proposal after the Worker has answered; a value a proposal already carried is replaced.
* ``dns_network_allowlist``: the network the container joins, exactly one block. A ``/29`` is the
  narrowest that works and the only size accepted: on an internal Docker network the network
  address, the gateway (the first host) and the broadcast address are taken, so a ``/30`` or
  ``/31`` holds one container and a ``/32`` none (measured; the scheduler's ``MIN_BLOCK_PREFIX``
  is the same number, which a test compares, as nothing here imports the scheduler), and the tool
  and the nameserver are two. Docker refuses a network that overlaps another, so the
  block must lie outside the ranges the run's scans use.

The control plane does not derive or check an allowlist for this action
(``docs/ADR_INLINE_DISPATCH_ALLOWLIST.md``: only ``NETWORK_ACTIONS``). What holds instead is
:func:`problems`, asked before a run starts, and dispatch's own refusal of a ``dns_server`` outside
the allowlist it is given.
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass

from harness.action_allowlist import offered_actions

DNS_RESOLVE = "dns.resolve"
#: The one size of block a dns.resolve container may join (the module's text says why).
BLOCK_PREFIX = 29


@dataclass(frozen=True)
class OptionalActions:
    """One run's optional actions and their values; the default is none of either."""

    names: tuple[str, ...] = ()
    dns_server: str | None = None
    dns_network_allowlist: tuple[str, ...] | None = None

    @property
    def dns_resolve(self) -> bool:
        return DNS_RESOLVE in self.names


OFF = OptionalActions()


def problems(optional: object) -> list[str]:
    """Why a run may not start with these; empty when it may."""
    if not isinstance(optional, OptionalActions):
        return [f"the optional actions are an OptionalActions, not {type(optional).__name__}"]
    try:
        offered_actions(optional.names)
    except ValueError as exc:
        return [str(exc)]
    server, allowlist = optional.dns_server, optional.dns_network_allowlist
    if not optional.dns_resolve:
        if server is not None or allowlist is not None:
            return ["dns_server or dns_network_allowlist is set and dns.resolve is not turned on"]
        return []
    if server is None or allowlist is None:
        return ["dns.resolve needs both dns_server and dns_network_allowlist, and has no "
                "default for either"]
    return _dns_problems(server, allowlist)


def _dns_problems(server: object, allowlist: object) -> list[str]:
    if not isinstance(allowlist, tuple) or len(allowlist) != 1 or not isinstance(allowlist[0], str):
        return ["dns_network_allowlist is a tuple of exactly one CIDR"]
    try:
        block = ipaddress.IPv4Network(allowlist[0])
    except ValueError:
        return [f"dns_network_allowlist {allowlist[0]!r} is not an IPv4 network"]
    if str(block) != allowlist[0] or block.prefixlen != BLOCK_PREFIX:
        return [f"dns_network_allowlist {allowlist[0]!r} is not a /{BLOCK_PREFIX}, the "
                "narrowest block the sandbox can use"]
    if not isinstance(server, str):
        return ["dns_server is an address, as a string"]
    try:
        address = ipaddress.IPv4Address(server)
    except ValueError:
        return [f"dns_server {server!r} is not an IPv4 address"]
    if address not in block:
        return [f"dns_server {server!r} is outside dns_network_allowlist {allowlist[0]!r}"]
    if address in (block.network_address, block.network_address + 1, block.broadcast_address):
        return [f"dns_server {server!r} is the network, gateway or broadcast address of "
                f"{allowlist[0]!r}: no container can have it"]
    return []
