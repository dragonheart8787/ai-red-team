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

``web.get`` (T2, plan item 274) needs three values, and has no default for any:

* ``web_ports``: the ports a proposal may name. 443 is refused: the adapter reads it as TLS, and a
  run's own egress proxy speaks plain HTTP only.
* ``web_tool_network``: one ``/29``, which holds the tool's container and the run's proxy and is
  removed after each run.
* ``web_target_network``: one block, which the proxy joins to reach the target. It is the range the
  scope object authorizes, or a part of it; ``function_api`` checks that for each proposal. Where
  the run also scans that range it must be the same block, or Docker refuses the second one.

``http.fingerprint`` (T3, plan item 279) has no value of its own and asks no host: it reads what a
web.get of the same run or an earlier one got. It is refused unless web.get is turned on too, whose
``web_ports`` are the ports it may name.

The networks of the actions turned on may not overlap each other.
"""

from __future__ import annotations

import ipaddress
from collections.abc import Iterable
from dataclasses import dataclass
from itertools import combinations

from harness.action_allowlist import offered_actions

DNS_RESOLVE = "dns.resolve"
WEB_GET = "web.get"
HTTP_FINGERPRINT = "http.fingerprint"

#: The TLS port, which the web.get adapter never asks in plain HTTP.
TLS_PORT = 443
#: The one size of block a dns.resolve container may join (the module's text says why).
BLOCK_PREFIX = 29


@dataclass(frozen=True)
class OptionalActions:
    """One run's optional actions and their values; the default is none of either."""

    names: tuple[str, ...] = ()
    dns_server: str | None = None
    dns_network_allowlist: tuple[str, ...] | None = None
    web_ports: tuple[int, ...] = ()
    web_tool_network: str | None = None
    web_target_network: str | None = None

    @property
    def web_get(self) -> bool:
        return WEB_GET in self.names

    @property
    def http_fingerprint(self) -> bool:
        return HTTP_FINGERPRINT in self.names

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
    found = _dns_values(optional) + _web_values(optional)
    if optional.http_fingerprint and not optional.web_get:
        found.append("http.fingerprint needs web.get turned on: it reads what a web.get got")
    return found or _overlaps(optional)


def _dns_values(optional: OptionalActions) -> list[str]:
    server, allowlist = optional.dns_server, optional.dns_network_allowlist
    if not optional.dns_resolve:
        if server is not None or allowlist is not None:
            return ["dns_server or dns_network_allowlist is set and dns.resolve is not turned on"]
        return []
    if server is None or allowlist is None:
        return ["dns.resolve needs both dns_server and dns_network_allowlist, and has no "
                "default for either"]
    return _dns_problems(server, allowlist)


def _web_values(optional: OptionalActions) -> list[str]:
    ports, tool, target = optional.web_ports, optional.web_tool_network, optional.web_target_network
    if not optional.web_get:
        if ports != () or tool is not None or target is not None:
            return ["web_ports, web_tool_network or web_target_network is set and web.get is not "
                    "turned on"]
        return []
    if not ports or tool is None or target is None:
        return ["web.get needs web_ports, web_tool_network and web_target_network, and has no "
                "default for any"]
    found = []
    if (not isinstance(ports, tuple) or len(set(ports)) != len(ports)
            or any(type(port) is not int or not 0 < port < 65536 or port == TLS_PORT
                   for port in ports)):
        found.append(f"web_ports {ports!r} is not a tuple of different ports without {TLS_PORT}")
    for name, value, fits in (
            ("web_tool_network", tool, lambda prefix: prefix == BLOCK_PREFIX),
            ("web_target_network", target, lambda prefix: prefix <= BLOCK_PREFIX)):
        block = _block(value)
        if block is None or not fits(block.prefixlen):
            found.append(f"{name} {value!r} is not an IPv4 network of a size it may have")
    return found


def _block(value: object) -> ipaddress.IPv4Network | None:
    """``value`` as a network, when it is one as a string in its own canonical form."""
    try:
        block = ipaddress.IPv4Network(value) if isinstance(value, str) else None
    except ValueError:
        return None
    return block if block is not None and str(block) == value else None


def _overlaps(optional: OptionalActions) -> list[str]:
    """Docker gives two networks no common address, so neither may the values."""
    values: Iterable[str | None] = (*(optional.dns_network_allowlist or ()),
                                    optional.web_tool_network, optional.web_target_network)
    blocks = [ipaddress.IPv4Network(value) for value in values if value is not None]
    return [f"the networks {one} and {other} overlap"
            for one, other in combinations(blocks, 2) if one.overlaps(other)]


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
