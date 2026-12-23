"""Container sandbox with a network-namespace CIDR allowlist (§8.3).

§8.3 splits egress enforcement by protocol. HTTP goes through a policy-aware
egress proxy that can check Host headers per request; raw TCP/UDP goes through
a network namespace whose egress is bound to an explicit CIDR allowlist. D6
built the second; D34 added the first, and both live here because both are
realized the same way — by what routes exist in a namespace.

**The two-network topology (D34).** A web.* run no longer puts the tool on the
network its targets are on. Two internal networks are created instead:

    tool container ──[ tool-side network ]── egress proxy ──[ target-side ]── target

The proxy is the only thing on both. The tool container's namespace therefore
holds a route to the proxy and to nothing else, so a tool that ignored its
``--proxy`` flag and addressed the target directly gets ENETUNREACH from the
kernel — the same fact ``probe_egress`` already knows how to establish, reused
rather than reasoned about again. That is the kernel-level half of D34's
evidence; the other half is the target's own access log, which is outside the
proxy's control and is where a refusal is actually proven.

Nmap keeps the single-network path: §8.3 routes raw TCP through the namespace
precisely because there is no application protocol for a proxy to read.

The allowlist is a list of CIDRs, never a hostname. §8.3 rejected the
"resolve the hostname, then write an iptables rule for the address" design
because the rule and the intention come apart: one name can map to many
addresses, they change when the TTL lapses, and DNS rebinding makes the gap
attacker-controlled. A CIDR does not move.

**How the boundary is enforced.** The container joins a Docker network created
with ``internal=True`` and the allowlisted CIDR as its subnet. Docker attaches
no default gateway to an internal network, so the container's namespace has a
route to the allowlisted range and to nothing else. Traffic to any other
address fails in the kernel with "network is unreachable" before a packet is
built. There is no filter to misconfigure and no rule ordering to get wrong —
the route simply does not exist.

The network is named deterministically from the allowlist and reused across
runs rather than created per run. That is not an optimization: a network
created fresh for one container has nothing else on it, so the allowlist would
describe a range containing only the scanner. The allowlisted network is
provisioned once and each run attaches to it, which is also how a real
deployment works — the range exists because the customer's assets are in it.

**One engagement on a network at a time (D59).** That reuse is correct for the
*assets* on the network and was wrong for the *tenants*: the name is a hash of
the allowlist alone, so two engagements authorizing the same range were handed
the same Docker bridge, and an engagement's tool container (or egress proxy, and
with it that capability's grant) was a reachable neighbour of the other's --
ICMP, TCP and HTTP-through-the-proxy all measured as reaching across. A bridge
with the same subnet cannot exist twice (Docker refuses the second), so two
engagements cannot each get a private copy of one range; what can be enforced is
that they are never on it together. Every container this sandbox creates carries
``OWNER_LABEL`` (the engagement id), and before one is started it is checked
against every other labelled container on the networks it joins: one belonging to
a different owner that is live -- or created earlier and about to be -- refuses
the newcomer with :class:`NetworkInUse`, before it starts. Containers without
the label (the targets a lab puts on the network) are the range's assets, not
tenants, and are not counted. Actions that need no network at all (code scans)
do not join one: ``run(no_network=True)`` uses ``network_mode='none'``, so there
is no segment to share.

That is also why the tool container drops every capability. A tool holding
NET_ADMIN could add the missing route itself, which would make the boundary
advisory. The sandbox is what the design calls the last physical boundary,
and it has to hold even when the three layers above it have been bypassed.

**A deadline inside the container (D65-A).** The budget (``max_duration_seconds``) is enforced
from here: ``wait(timeout)`` and then ``kill()``. A control plane that dies in between leaves the
container running -- one given a 5 s budget was still running 21 s after its parent was
``kill -9``'d. So every tool container's command is wrapped in ``cyberorch-deadline``
(``tool_gateway/deadline/``), a small static program that runs as PID 1, starts the tool, and ends
the container with exit 124 ten seconds after the budget if nothing else has. It is bind-mounted
read-only, its sha256 is checked against the committed ``SHA256SUMS`` before **every** run, and a
missing or altered helper stops the run before a container exists
(:class:`DeadlineHelperUnavailable`, a :class:`NotStarted`). Running without it is spelled
``deadline_helper=None`` by the caller; there is no default that does. See
``tool_gateway/deadline_helper.py`` and ``docs/D65A_CONTAINER_DEADLINE_DESIGN.md``.

DEFERRED — enforcement against a non-Docker network
---------------------------------------------------
The allowlisted CIDR is realized as a Docker-managed bridge subnet, so targets
have to live inside it. That is enough for MVP-Kernel, where the targets are
containers, and it is genuinely namespace-level enforcement: the tests confirm
the kernel returns ENETUNREACH for anything outside the range.

It is not enough for a real engagement, where the allowlist describes a
customer's actual network. Such a deployment would attach a routed or macvlan
network restricted to the same CIDR. **This has never been exercised, and no
test here covers it.** The enforcement mechanism should be unchanged — the
namespace holds a route to the allowlist and no default route, which is a
property of the routing table rather than of the driver — but "should be" is
the honest phrasing, and the difference between a bridge and a macvlan is
exactly the sort of place where a boundary quietly stops holding.

If it is implemented, three things are not negotiable:

1. **The confinement tests must run against the new driver.** The existing
   suite proves a bridge network confines; it says nothing about a macvlan.
   Passing tests on the old driver is not evidence about the new one.
2. **Confinement is confirmed with the kernel, never with the tool.** Under
   -Pn a scanner reports an unroutable target as "host up, port filtered",
   identical to a firewall in front of a reachable host. probe_egress asks
   connect() instead, and ENETUNREACH is the only answer that means nothing
   left the namespace — EHOSTUNREACH means traffic did leave.
3. **No capability may widen the allowlist.** The sandbox is configured from
   the engagement's allowlist and never from the capability being executed.
   A routed setup makes it tempting to derive the network from the target,
   which would delete the §8.3 boundary while appearing to preserve it.
"""

from __future__ import annotations

import calendar
import contextlib
import hashlib
import ipaddress
import json
import logging
import os
import socket
import tempfile
import threading
import time
import uuid
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from tool_gateway import deadline_helper as dh
from tool_gateway import output_caps

try:  # pragma: no cover - import guard
    import docker
    from docker.errors import APIError, DockerException, ImageNotFound, NotFound
except ImportError:  # pragma: no cover
    docker = None
    APIError = DockerException = ImageNotFound = NotFound = Exception

try:  # pragma: no cover - import guard
    # The docker SDK does not wrap a dropped connection: against a client that was connected and
    # whose daemon has since died, a call raises this, not a ``DockerException`` (D58 E6).
    from requests.exceptions import ConnectionError as _RequestsConnectionError
except ImportError:  # pragma: no cover
    _RequestsConnectionError = ConnectionError

logger = logging.getLogger("cyberorch.sandbox")

DEFAULT_IMAGE = "cyberorch/nmap:local"

#: Image for the policy-aware egress proxy (§8.3, D34).
PROXY_IMAGE = "cyberorch/egress-proxy:local"

#: Port the proxy listens on inside its container.
PROXY_PORT = 3128

#: Fixed in-container paths for the TLS material delivered by read-only bind
#: mount (D35). Paths, not contents: the private keys never pass through argv
#: or the environment, where `docker inspect` and the process table would
#: expose them. The tool reads the CA at TOOL_CA_PATH via curl --cacert; the
#: proxy reads its leaf at the two PROXY_LEAF_* paths.
TOOL_CA_PATH = "/etc/cyberorch/engagement-ca.pem"
PROXY_LEAF_CERT_PATH = "/etc/cyberorch/leaf-cert.pem"
PROXY_LEAF_KEY_PATH = "/etc/cyberorch/leaf-key.pem"


def _write_pem_tempfile(pem: str, mode: int) -> str:
    """Write PEM to a host temp file with ``mode`` and return its path.

    The file is bind-mounted read-only into a container; it must outlive the
    container, so the caller removes it on teardown rather than here.
    """
    fd, path = tempfile.mkstemp(suffix=".pem", prefix="cyberorch-tls-")
    try:
        os.write(fd, pem.encode())
    finally:
        os.close(fd)
    os.chmod(path, mode)
    return path


def _write_secret_tempfile(pem: str) -> str:
    """A private key: 0600, readable only by the uid that wrote it.

    Whoever reads it inside a container must *be* that uid. Every container
    here runs with ``cap_drop=["ALL"]``, so container root has no
    CAP_DAC_OVERRIDE and is refused a 0600 file it does not own — which is why
    :meth:`DockerSandbox.start_egress_proxy` runs the proxy as the host uid
    rather than loosening the mode (D35; CI's runner is not uid 0, the dev
    container is, and that difference is how this was found).
    """
    return _write_pem_tempfile(pem, 0o600)


def _write_public_tempfile(pem: str) -> str:
    """A certificate: 0644. It is public; hiding it protects nothing."""
    return _write_pem_tempfile(pem, 0o644)


def _host_user() -> str:
    """``uid:gid`` of this process, the owner of every file it writes."""
    return f"{os.getuid()}:{os.getgid()}"


def _unlink_all(paths: Sequence[str]) -> None:
    """Remove host temp files, ignoring ones already gone."""
    for path in paths:
        try:
            os.unlink(path)
        except OSError:
            pass


class SandboxUnavailable(RuntimeError):
    """Docker is not usable, or the tool image is missing.

    Raised rather than degraded into a skip or a simulated run. A sandbox that
    silently does not sandbox is worse than one that refuses to start.
    """


class NotStarted(SandboxUnavailable):
    """The sandbox failed *before any container of this run was started* (D58-7).

    A subclass so every existing ``except SandboxUnavailable`` still catches it, and a separate
    type because callers must be able to tell it apart: nothing of the run executed, so the outcome
    is **known** (failed, not run) and the action can be tried again -- unlike a failure at or after
    ``start()``, where the tool may or may not have run (``UNKNOWN_OUTCOME``, §8.8). A plain
    :class:`SandboxUnavailable` makes no such claim and is still recorded as unknown.

    Raised only at points where that is provable: the daemon cannot be reached, the tool image is
    absent, the confined network cannot be had, or the container could not be *created*. Never from
    ``start()`` onwards. ``reason`` is a stable code; the message never names another engagement.
    """

    reason = "sandbox_not_started"


class DaemonUnreachable(NotStarted):
    """Docker could not be reached, so no container for this run could exist."""

    reason = "docker_unreachable"


class ImageNotPresent(NotStarted):
    """The tool image is not on this host; nothing was created from it."""

    reason = "tool_image_missing"


class ContainerStartRefused(NotStarted):
    """The daemon answered ``start()`` with an error and the container provably never ran (D58-7).

    The exit D58-7 first missed: it typed everything up to ``containers.create`` and left
    ``start()`` alone, but Docker can create a container and then fail to *start* it for a
    reason that happens before any process exists -- the case that surfaced was the network
    setup ("no available IPv4 addresses" on a one-address pool). The daemon's reply is an
    ``APIError``; the container is then ``created`` with no PID and a zero ``StartedAt``. Raised
    only when that is what an inspection shows -- see :meth:`DockerSandbox._start_container`.
    """

    reason = "container_start_refused"


class NetworkNotAvailable(NotStarted):
    """The sandbox refused *before any container existed* because of the network.

    Nothing started, so unlike a failure at or after ``start()`` the outcome is known and the
    action can be retried later.
    """

    reason = "network_unavailable"


class NetworkInUse(NetworkNotAvailable):
    """Another engagement has a live container on a network this one would join (D59)."""

    reason = "network_in_use_by_another_engagement"


class NetworkRangeConflict(NetworkNotAvailable):
    """Docker refused the network because its range overlaps an existing one."""

    reason = "network_range_conflicts_with_another_network"


class DeadlineHelperUnavailable(NotStarted):
    """The in-container deadline helper cannot be used, so no container was created (D65-A).

    Missing, unreadable, not executable, not the pinned bytes, no pin for this architecture, or its
    in-container path already taken. ``reason`` is the stable code (``deadline_helper_*``). Nothing
    runs without a deadline: the alternative to this error is a tool that can outlive the control
    plane, which is the exposure the helper exists to close.
    """

    reason = "deadline_helper_unavailable"

    def __init__(self, message: str, reason: str | None = None) -> None:
        super().__init__(message)
        if reason is not None:
            self.reason = reason


class ToolNotExecutable(ContainerStartRefused):
    """The helper started and then could not execute the tool's command: the tool never ran.

    Without the helper this was Docker refusing ``start()`` for a command that does not exist
    (:class:`ContainerStartRefused`); with it, ``exec`` happens inside the container, so the helper
    reports it instead -- exit 127 and one line on stderr, nothing else. Only that exact shape
    counts; a tool that merely exits 127 is a result.
    """

    reason = "tool_command_not_executable"


#: Label every sandbox-created container carries: the engagement it works for
#: (``NO_OWNER`` when the caller named none -- probes and lab scripts). Two
#: containers with different owners are never live on one network at once.
OWNER_LABEL = "cyberorch.owner"
NO_OWNER = ""

#: Label carrying the container's in-container deadline in seconds, or ``none`` when the caller
#: opted out. The reconciler reads it (D64) and reports a container without one.
DEADLINE_LABEL = "cyberorch.deadline"

#: Default for ``run(deadline_helper=...)``: "the helper built from this repository". A sentinel,
#: not ``None``, so that turning the deadline off is something a caller writes.
_REPOSITORY_HELPER: Any = object()

#: Container states in which a container can still send or receive.
_LIVE_STATES = frozenset({"created", "running", "paused", "restarting"})


def _creation_key(container) -> tuple[int, int, str]:
    """When a container was created, as a sortable key (ties broken by id).

    Docker prints ``Created`` as RFC 3339 with the fraction trimmed of trailing
    zeros, so the strings do not sort as times; parse them.
    """
    stamp = container.attrs["Created"].rstrip("Z")
    whole, _, fraction = stamp.partition(".")
    seconds = calendar.timegm(time.strptime(whole, "%Y-%m-%dT%H:%M:%S"))
    return (seconds, int((fraction + "000000000")[:9]), container.id)


@dataclass(frozen=True)
class SandboxResult:
    exit_code: int
    stdout: str
    stderr: str
    timed_out: bool
    duration_seconds: float
    network_allowlist: tuple[str, ...]
    image: str
    # K2b1: whether a stream went over its cap (the run was then killed and only the cap was
    # kept), and the cap that was hit -- stdout's when both were.
    stdout_truncated: bool = False
    stderr_truncated: bool = False
    output_cap_bytes: int | None = None

    @property
    def succeeded(self) -> bool:
        return self.exit_code == 0 and not self.timed_out

    @property
    def output_truncated(self) -> bool:
        return self.stdout_truncated or self.stderr_truncated

    def as_dict(self) -> dict[str, Any]:
        return {
            "exit_code": self.exit_code,
            "timed_out": self.timed_out,
            "duration_seconds": round(self.duration_seconds, 3),
            "network_allowlist": list(self.network_allowlist),
            "image": self.image,
            "stdout_truncated": self.stdout_truncated,
            "stderr_truncated": self.stderr_truncated,
            "output_cap_bytes": self.output_cap_bytes,
        }


#: How long run() waits, once the container has ended, for the reader of its output (K2b1).
READER_JOIN_SECONDS = 10.0


class _CappedReader:
    """Reads a container's attached output, each stream up to its cap (K2b1).

    The frames are ``(stdout, stderr)`` pairs (``attach(demux=True)``). A frame that takes a stream
    over its cap keeps only up to the cap, flags that stream, closes the stream, kills the
    container -- once -- and ends the reading: nothing after it is pulled. ``complete`` is True only
    when the stream ended by itself or at a cap; anything else (an error, a reader still running
    when run() gives up on it) leaves the output not known to be whole, and run() counts both
    streams as truncated.
    """

    def __init__(self, stream, container, stdout_cap: int, stderr_cap: int):
        self.stream, self.container = stream, container
        self.caps = (stdout_cap, stderr_cap)
        self.kept = (bytearray(), bytearray())
        self.truncated = [False, False]
        self.complete = False
        self.thread = threading.Thread(target=self._read, name="sandbox-output", daemon=True)

    def _take(self, which: int, data: bytes | None) -> None:
        if not data:
            return
        kept, cap = self.kept[which], self.caps[which]
        room = cap - len(kept)
        if len(data) > room:
            kept.extend(data[:max(room, 0)])
            self.truncated[which] = True
        else:
            kept.extend(data)

    def _read(self) -> None:
        try:
            for out, err in self.stream:
                self._take(0, out)
                self._take(1, err)
                if self.truncated[0] or self.truncated[1]:
                    # Our end first: a daemon whose attach writer is blocked on a reader that
                    # stopped reading does not answer the kill (measured: the kill's POST hung).
                    with contextlib.suppress(Exception):
                        self.stream.close()
                    try:
                        self.container.kill()
                    except (DockerException, NotFound):
                        pass
                    break
            self.complete = True
        except Exception as exc:  # noqa: BLE001 - an unreadable stream is an incomplete output
            logger.warning("the output of container %s could not be read whole (%s)",
                           getattr(self.container, "short_id", "?"), type(exc).__name__)

    def cap_hit(self) -> int | None:
        if self.truncated[0]:
            return self.caps[0]
        if self.truncated[1]:
            return self.caps[1]
        return None


def validate_allowlist(cidrs: Sequence[str]) -> tuple[str, ...]:
    """Normalize the allowlist, refusing anything that is not a real CIDR.

    A hostname here would be the §8.3 mistake wearing different clothes, so
    values that do not parse as networks are rejected outright rather than
    resolved.
    """
    if not cidrs:
        raise ValueError("a sandbox requires an explicit CIDR allowlist (§8.3)")
    normalized = []
    for entry in cidrs:
        try:
            network = ipaddress.ip_network(entry, strict=False)
        except ValueError as exc:
            raise ValueError(
                f"{entry!r} is not a CIDR. §8.3 binds egress to address ranges, "
                "never to names that have to be resolved first."
            ) from exc
        if network.prefixlen == 0:
            raise ValueError(f"{entry!r} allows every address; that is not an allowlist")
        normalized.append(str(network))
    return tuple(normalized)


def target_within_allowlist(target: str, allowlist: Sequence[str]) -> bool:
    """Whether an address or range falls inside the allowlist."""
    try:
        candidate = ipaddress.ip_network(target, strict=False)
    except ValueError:
        return False
    return any(
        candidate.subnet_of(ipaddress.ip_network(entry, strict=False))
        for entry in allowlist
        if ipaddress.ip_network(entry, strict=False).version == candidate.version
    )


@dataclass(frozen=True)
class ProxyEndpoint:
    """A running egress proxy, and the two networks it bridges (D34)."""

    container_id: str
    name: str
    url: str
    tool_side: tuple[str, ...]
    target_side: tuple[str, ...]
    #: Host temp files (leaf cert + key) bind-mounted into the proxy, removed
    #: by stop_egress_proxy. Empty when the proxy is HTTP-only (no TLS).
    secret_files: tuple[str, ...] = ()
    #: Whether the proxy was given a leaf and can terminate TLS.
    tls: bool = False


@contextlib.contextmanager
def _daemon_errors_are_not_started():
    """Translate a daemon/connection failure in the pre-start phase into :class:`DaemonUnreachable`.

    Wrapped around exactly the calls that precede the container's existence (client, image check,
    network, ``containers.create``). Typed errors raised inside -- :class:`ImageNotPresent`,
    :class:`NetworkNotAvailable` -- pass through unchanged; ``ImageNotFound``/``NotFound`` that a
    caller handles itself never reach here. Deliberately *not* wrapped around ``start()`` or what
    follows: a connection lost there leaves a run that may have executed, which is not
    "not started".
    """
    try:
        yield
    except NotStarted:
        raise
    except (DockerException, _RequestsConnectionError) as exc:
        raise DaemonUnreachable(f"docker is not reachable: {exc}") from exc


def _is_only_the_helpers_refusal(stderr: str) -> bool:
    """Whether stderr is exactly the helper's one "cannot execute" line and nothing else.

    A tool that exits 127 on its own, or writes anything before or after, is not this: its output is
    a result. (A tool that forges the line and exits 127 makes its own run read as "not started";
    that costs the tool its own output and nothing else, and is the price of the helper having no
    channel to the control plane but exit status and stderr.)
    """
    lines = stderr.strip().splitlines()
    return len(lines) == 1 and lines[0].startswith(dh.NOT_EXECUTABLE_PREFIX)


def _docker_time(text: str) -> datetime:
    return datetime.fromisoformat(text.replace("Z", "+00:00"))


def _ran_for_the_deadline(container, deadline_seconds: int | None) -> bool:
    """Whether Docker's own clock says this container ran at least ``deadline - tolerance``.

    The discriminator for exit 124 (D65-A): the number is also what ``timeout(1)`` uses and what a
    tool may exit with for its own reasons, but a tool cannot make the container's
    ``StartedAt``/``FinishedAt`` span longer. Anything that cannot be read is "no": the exit stays a
    plain 124, which is a failure either way.
    """
    if deadline_seconds is None:
        return False
    try:
        container.reload()
        state = container.attrs["State"]
        ran = (_docker_time(state["FinishedAt"]) - _docker_time(state["StartedAt"])).total_seconds()
    except (DockerException, _RequestsConnectionError, KeyError, ValueError, TypeError):
        return False
    return ran >= deadline_seconds - dh.TOLERANCE_SECONDS


@dataclass
class DockerSandbox:
    """Runs one command in a network-confined container."""

    image: str = DEFAULT_IMAGE
    memory_limit: str = "512m"
    pids_limit: int = 256
    _client: Any = field(default=None, repr=False)

    def client(self):
        if self._client is not None:
            return self._client
        if docker is None:
            raise DaemonUnreachable("the docker SDK is not installed")
        try:
            client = docker.from_env()
            client.ping()
        except (DockerException, _RequestsConnectionError) as exc:
            self._client = None
            raise DaemonUnreachable(f"docker is not reachable: {exc}") from exc
        self._client = client
        return self._client

    def network_name(self, allowlist: Sequence[str]) -> str:
        """Deterministic name for the network backing one allowlist."""
        digest = hashlib.sha256("|".join(sorted(allowlist)).encode()).hexdigest()[:12]
        return f"cyberorch-allow-{digest}"

    @staticmethod
    def _start_container(container) -> None:
        """``container.start()``, with a daemon refusal typed *only* when the container never ran.

        ``start()`` is where "nothing started" stops being provable by position: a connection lost
        here may or may not have launched the process (that stays untyped, ``UNKNOWN_OUTCOME``).
        An ``APIError`` is different -- the daemon answered, with an error -- and Docker's own
        record then says whether anything ran: ``Status == 'created'``, no PID, ``StartedAt`` still
        the zero time. Only that combination is :class:`ContainerStartRefused`; an inspection that
        fails, or shows anything else, re-raises the original error and the run stays unplaced.
        """
        try:
            container.start()
        except APIError as exc:
            try:
                container.reload()
                state = container.attrs.get("State", {})
            except (DockerException, _RequestsConnectionError):
                raise exc from None
            never_ran = (
                state.get("Status") == "created"
                and not state.get("Running")
                and not state.get("Pid")
                and str(state.get("StartedAt", "")).startswith("0001-01-01")
            )
            if not never_ran:
                raise
            logger.warning("docker refused to start container %s: %s",
                           getattr(container, "short_id", "?"), exc.explanation or exc)
            raise ContainerStartRefused(
                "docker refused to start the container; nothing of this run executed"
            ) from exc

    def ensure_network(self, allowlist: Sequence[str]):
        """Get or create the internal network for this allowlist.

        Idempotent, because several runs share one allowlist and Docker refuses
        two networks over the same subnet. Reuse is also what makes the
        allowlist meaningful: the range has to contain the targets.
        """
        allowlist = validate_allowlist(allowlist)
        client = self.client()
        name = self.network_name(allowlist)
        try:
            return client.networks.get(name)
        except NotFound:
            pass
        try:
            return client.networks.create(
                name=name,
                driver="bridge",
                # No default gateway is attached to an internal network, so the
                # namespace has no route off the allowlisted range. This one
                # flag is the boundary.
                internal=True,
                ipam=docker.types.IPAMConfig(
                    pool_configs=[docker.types.IPAMPool(subnet=cidr)
                                  for cidr in allowlist]
                ),
                labels={"cyberorch.allowlist": ",".join(allowlist)},
            )
        except DockerException as exc:
            if "overlap" in str(exc).lower():
                # Provably nothing started, and not a daemon fault: a range that
                # collides with a network Docker already has (another engagement's
                # allowlist, or a lab's). Typed so dispatch records "not started"
                # rather than "unknown outcome".
                raise NetworkRangeConflict(
                    f"the range {list(allowlist)} overlaps an existing network and "
                    "cannot be given its own"
                ) from exc
            raise NetworkNotAvailable(
                f"could not create the confined network for {allowlist}: {exc}"
            ) from exc

    def _assert_exclusive(self, container, network_names: Sequence[str], owner: str) -> None:
        """Refuse to start ``container`` beside another engagement's (D59).

        Called after the container is created and attached, before it is started,
        so nothing of this run has executed when it is refused. Two callers can
        reach this at the same moment, so it must not be "look, then go": each
        sees the other's created container. The rule that decides it is creation
        order -- a container yields only to a live container of another owner that
        is running, or that was created before it. The later of two simultaneous
        creators therefore always sees the earlier one and refuses, while the
        earlier ignores the later (which is about to refuse) and proceeds; exactly
        one wins and the loser has not started.
        """
        client = self.client()
        mine = _creation_key(container)
        for network_name in network_names:
            for other in client.containers.list(
                all=True, filters={"label": OWNER_LABEL, "network": network_name},
                ignore_removed=True,
            ):
                if other.id == container.id:
                    continue
                try:
                    other.reload()
                except NotFound:         # removed since it was listed: it is not on the network
                    continue
                other_owner = (other.labels or {}).get(OWNER_LABEL, NO_OWNER)
                if other_owner == owner or other.status not in _LIVE_STATES:
                    continue
                if other.status == "created" and _creation_key(other) > mine:
                    continue
                # The operator needs to know who; the message (which reaches the
                # refused engagement's audit trail) must not say.
                logger.warning(
                    "network %s refused for owner %r: container %s of owner %r is %s on it",
                    network_name, owner, other.short_id, other_owner, other.status,
                )
                raise NetworkInUse(
                    "the network for this allowlist is in use by another engagement; "
                    "nothing was started"
                )

    def remove_network(self, allowlist: Sequence[str]) -> None:
        """Tear down an allowlist network. Used by tests and engagement teardown."""
        try:
            self.client().networks.get(
                self.network_name(validate_allowlist(allowlist))
            ).remove()
        except (DockerException, NotFound, ValueError):
            pass

    def start_egress_proxy(
        self, *, grant: Mapping[str, Any], tool_side: Sequence[str],
        target_side: Sequence[str], run_id: str | None = None,
        leaf_cert_pem: str | None = None, leaf_key_pem: str | None = None,
        engagement_id: str | None = None,
    ) -> ProxyEndpoint:
        """Start the proxy bridging the tool-side and target-side networks.

        The grant is passed as one JSON argument at start time and cannot be
        changed afterwards: the proxy's life is one capability's life. There is
        no control socket, no reload, and no flag that widens it — a proxy that
        could be reconfigured while running would be a second place where
        authorization is decided, and §8.3 puts that decision upstream.

        The tool-side network is the *only* one the tool container joins, so
        the proxy is the only address it can reach. That is what makes the
        kernel the witness for "the tool cannot go around the proxy": the
        route is absent, not filtered.

        ``leaf_cert_pem`` / ``leaf_key_pem`` enable TLS termination (D35). They
        are written to 0600 host files and bind-mounted read-only, and only
        their *paths* are passed as arguments — the key never enters argv. The
        proxy runs as the host uid so it owns, and can read, that 0600 key. With
        neither, the proxy is HTTP-only and refuses CONNECT, the honest D34
        answer for "cannot inspect this tunnel". Both or neither: a cert
        without a key is a misconfiguration, not a mode.

        ``engagement_id`` names who the proxy works for (D59). The proxy
        carries one capability's grant and listens on the tool-side network, so
        any container that can reach it can spend that grant; it is therefore
        held to the same rule as a tool run -- refused with
        :class:`NetworkInUse` if another engagement has a live container on
        either network -- and, as a tenant of the tool-side network itself,
        keeps other engagements' tool containers off it for as long as it lives.
        """
        if bool(leaf_cert_pem) != bool(leaf_key_pem):
            raise ValueError("leaf_cert_pem and leaf_key_pem must be given together")
        tool_side = validate_allowlist(tool_side)
        target_side = validate_allowlist(target_side)
        if set(tool_side) & set(target_side):
            raise ValueError(
                "the tool-side and target-side networks must be different "
                "ranges; sharing one would put the tool back on the target's "
                "network and leave the proxy advisory"
            )

        client = self.client()
        try:
            client.images.get(PROXY_IMAGE)
        except ImageNotFound as exc:
            raise ImageNotPresent(
                f"image {PROXY_IMAGE!r} is not present. Build it with "
                "tool_gateway/images/build_egress_proxy_image.sh"
            ) from exc

        tool_network = self.ensure_network(tool_side)
        target_network = self.ensure_network(target_side)
        name = f"cyberorch-egress-{run_id or uuid.uuid4().hex[:12]}"

        proxy_args = [
            "--grant", json.dumps(grant, sort_keys=True),
            "--bind", "0.0.0.0", "--port", str(PROXY_PORT),
        ]
        volumes: dict[str, dict[str, str]] = {}
        secret_files: list[str] = []
        if leaf_cert_pem and leaf_key_pem:
            cert_path = _write_secret_tempfile(leaf_cert_pem)
            key_path = _write_secret_tempfile(leaf_key_pem)
            secret_files = [cert_path, key_path]
            volumes[cert_path] = {"bind": PROXY_LEAF_CERT_PATH, "mode": "ro"}
            volumes[key_path] = {"bind": PROXY_LEAF_KEY_PATH, "mode": "ro"}
            proxy_args += ["--leaf-cert", PROXY_LEAF_CERT_PATH,
                           "--leaf-key", PROXY_LEAF_KEY_PATH]

        container = client.containers.create(
            image=PROXY_IMAGE,
            # Arguments only. The image sets an ENTRYPOINT of
            # ["/usr/bin/python3", "-u", "/opt/egress_proxy.py"], so `command`
            # is *appended* to it rather than replacing it -- passing the
            # interpreter and script again put them in the proxy's own argv,
            # argparse refused them, and the container exited before binding.
            # The tests then reported an unreachable proxy, which is a true
            # statement about the wrong thing.
            command=proxy_args,
            volumes=volumes,
            # The uid that wrote the leaf key, so the key can stay 0600. Not
            # root: with every capability dropped, container root cannot read
            # another uid's 0600 file, and the fix that keeps the key private
            # is for the proxy to be its owner, not for the key to be readable
            # by everyone. The proxy binds a high port and writes nothing, so
            # it needs nothing root has.
            user=_host_user(),
            name=name,
            network=tool_network.name,
            # The proxy is confined exactly as the tool is. It holds no
            # credential and owns no decision the control plane did not
            # already make, so there is nothing it needs that the tool does
            # not, and a privileged proxy would be a way around the boundary
            # it exists to enforce.
            cap_drop=["ALL"],
            privileged=False,
            security_opt=["no-new-privileges:true"],
            read_only=True,
            mem_limit=self.memory_limit,
            pids_limit=self.pids_limit,
            labels={"cyberorch.egress_proxy": "1",
                    "cyberorch.run_id": run_id or "",
                    OWNER_LABEL: engagement_id or NO_OWNER},
        )
        try:
            target_network.connect(container)
            self._assert_exclusive(
                container, [tool_network.name, target_network.name],
                engagement_id or NO_OWNER,
            )
            container.start()
            container.reload()
            networks = container.attrs["NetworkSettings"]["Networks"]
            address = networks[tool_network.name]["IPAddress"]
        except Exception:
            try:
                container.remove(force=True)
            except (DockerException, NotFound):
                pass
            _unlink_all(secret_files)
            raise

        if not address:
            try:
                container.remove(force=True)
            except (DockerException, NotFound):
                pass
            _unlink_all(secret_files)
            raise SandboxUnavailable(
                "the egress proxy has no address on the tool-side network"
            )

        try:
            self._wait_until_listening(container)
        except Exception:
            _unlink_all(secret_files)
            raise

        return ProxyEndpoint(
            container_id=container.id, name=name,
            url=f"http://{address}:{PROXY_PORT}",
            tool_side=tool_side, target_side=target_side,
            secret_files=tuple(secret_files), tls=bool(leaf_cert_pem),
        )

    @staticmethod
    def _wait_until_listening(container, timeout_seconds: float = 15.0) -> None:
        """Block until the proxy says it has bound its socket.

        ``start()`` returns when the container is created, not when the process
        inside it is listening, so without this the first request races the
        interpreter and the caller sees a connection refused. D31 learned this
        with the web target; the same gate is applied here rather than
        rediscovered.

        More importantly it makes a proxy that *never* starts report itself as
        that, with its own output attached. The alternative was what CI showed:
        four tests failing with "no_answer", which is a true statement about
        an unreachable address and says nothing about why.
        """
        deadline = time.monotonic() + timeout_seconds
        while time.monotonic() < deadline:
            logs = container.logs(stdout=True, stderr=True).decode(errors="replace")
            if "egress proxy listening" in logs:
                return
            container.reload()
            if container.status != "running":
                break
            time.sleep(0.2)

        logs = container.logs(stdout=True, stderr=True).decode(errors="replace")
        try:
            container.remove(force=True)
        except (DockerException, NotFound):
            pass
        raise SandboxUnavailable(
            "the egress proxy never started listening. Its output was:\n" + logs
        )

    def proxy_logs(self, endpoint: ProxyEndpoint) -> str:
        """The proxy container's output.

        Provided for operators and for diagnosing a failing run. Deliberately
        *not* what any test asserts a refusal with: a proxy reporting that it
        refused something is a proxy reporting on itself. The refusal is proven
        with the target's log, where the request is absent.
        """
        try:
            container = self.client().containers.get(endpoint.container_id)
            return container.logs(stdout=True, stderr=True).decode(errors="replace")
        except (DockerException, NotFound):
            return ""

    def stop_egress_proxy(self, endpoint: ProxyEndpoint) -> None:
        """Remove the proxy container and its leaf files. Networks outlive it."""
        try:
            self.client().containers.get(endpoint.container_id).remove(force=True)
        except (DockerException, NotFound):
            pass
        # The leaf key file is short-lived by design; do not leave it on the
        # host after the proxy that used it is gone.
        _unlink_all(endpoint.secret_files)

    def remove_run_proxy(self, run_id: str) -> bool:
        """Remove every egress proxy labelled with ``run_id``; whether none is left (plan item 274).

        By label and not by endpoint, so that a proxy whose start failed half-way is found too. The
        answer is what Docker lists afterwards: a removal that failed, and a daemon that does not
        answer, are both ``False``.
        """
        labels = {"label": ["cyberorch.egress_proxy", f"cyberorch.run_id={run_id}"]}
        try:
            containers = self.client().containers
            for container in containers.list(all=True, filters=labels, ignore_removed=True):
                try:
                    container.remove(force=True)
                except (DockerException, NotFound):
                    pass                                        # the listing below is the answer
            return not containers.list(all=True, filters=labels, ignore_removed=True)
        except (SandboxUnavailable, DockerException, _RequestsConnectionError):
            return False

    def network_absent(self, allowlist: Sequence[str]) -> bool:
        """Whether Docker says there is no network for this allowlist; no answer is ``False``."""
        try:
            self.client().networks.get(self.network_name(validate_allowlist(allowlist)))
        except NotFound:
            return True
        except (SandboxUnavailable, DockerException, _RequestsConnectionError):
            return False
        return False

    def probe_egress(
        self, *, target: str, port: int, network_allowlist: Sequence[str],
        timeout_seconds: int = 5, engagement_id: str | None = None,
    ) -> str:
        """Ask the kernel whether the sandbox can reach an address.

        Returns one of:

        ``network_unreachable``
            ENETUNREACH. The namespace holds no route for that network, so no
            packet was built. This is the §8.3 boundary holding.
        ``host_unreachable``
            EHOSTUNREACH. There *is* a route — the address is on a network the
            sandbox can use — and the host did not answer ARP. Traffic left the
            namespace.
        ``no_answer``
            A connection was attempted and timed out or was refused.
        ``reachable``
            A connection succeeded.

        The distinction between the first two carries the whole result, and it
        is easy to lose: both read as "no route" in English, and collapsing
        them makes a confinement test pass whenever the target simply happens
        to be absent. Only ENETUNREACH means nothing left the namespace.

        This exists because the scanner's own report cannot answer the
        question. Run with -Pn, nmap describes a target it has no route to as
        "host up, port filtered" — indistinguishable from a firewall in front
        of a reachable host.
        """
        result = self.run(
            command=["/usr/bin/ncat", "-w", str(timeout_seconds), "-v",
                     target, str(port)],
            network_allowlist=network_allowlist,
            max_duration_seconds=timeout_seconds + 10,
            engagement_id=engagement_id,
        )
        combined = f"{result.stdout}\n{result.stderr}"
        if "Network is unreachable" in combined:
            return "network_unreachable"
        if "No route to host" in combined:
            return "host_unreachable"
        if "TIMEOUT" in combined or "Connection refused" in combined:
            return "no_answer"
        return "reachable"

    @staticmethod
    def _verified_helper(requested: Any, source_mounts, tmpfs) -> dh.VerifiedHelper | None:
        """The helper to mount, checked just now -- or None when the caller opted out.

        Raised as :class:`DeadlineHelperUnavailable` before anything exists, so the run is recorded
        as "not started" and can be retried; never degraded into a run without a deadline.
        """
        if requested is None:
            return None
        taken = set((source_mounts or {}).values()) | set(tmpfs or {})
        if dh.CONTAINER_PATH in taken:
            raise DeadlineHelperUnavailable(
                f"{dh.CONTAINER_PATH} is already used by another mount of this run",
                "deadline_helper_path_in_use",
            )
        try:
            return dh.verify(None if requested is _REPOSITORY_HELPER else requested)
        except dh.HelperProblem as exc:
            logger.error("deadline helper refused (%s): %s", exc.reason, exc)
            raise DeadlineHelperUnavailable(str(exc), exc.reason) from exc

    def _image_entrypoint(self, client) -> list[str]:
        """The image's own ENTRYPOINT (``[]`` for none), which the helper's argv must carry on."""
        entrypoint = client.images.get(self.image).attrs.get("Config", {}).get("Entrypoint")
        return [str(part) for part in entrypoint] if entrypoint else []

    def ensure_image(self) -> None:
        """Confirm the tool image exists locally.

        Never pulls. The image is built from the operator's own installation by
        tool_gateway/images/build_nmap_image.sh, so what runs in the sandbox is
        pinned to what was installed rather than to a tag that can move.
        """
        try:
            self.client().images.get(self.image)
        except ImageNotFound as exc:
            raise ImageNotPresent(
                f"image {self.image!r} is not present. Build it with "
                "tool_gateway/images/build_nmap_image.sh"
            ) from exc

    def run(
        self,
        *,
        command: Sequence[str],
        network_allowlist: Sequence[str],
        max_duration_seconds: int,
        run_id: str | None = None,
        stdin: str | None = None,
        ca_cert_pem: str | None = None,
        tmpfs: Mapping[str, str] | None = None,
        source_mounts: Mapping[str, str] | None = None,
        engagement_id: str | None = None,
        no_network: bool = False,
        deadline_helper: Any = _REPOSITORY_HELPER,
        stdout_cap_bytes: int | None = None,
        stderr_cap_bytes: int | None = None,
    ) -> SandboxResult:
        """Execute ``command`` confined to ``network_allowlist``.

        ``engagement_id`` is who the run is for (D59), recorded on the container
        as ``OWNER_LABEL``. If a container of a *different* owner is live on the
        network this run would join, :class:`NetworkInUse` is raised before this
        run's container starts. Omitting it is allowed (probes, lab scripts) and
        makes the run an owner of its own -- distinct from every engagement, so
        it is kept apart from them too; production dispatch always passes it.

        ``no_network`` runs the container with ``network_mode='none'``: no
        interface but loopback, and no network object for another engagement to
        share. The allowlist is still validated and recorded (for the
        fingerprint and the audit trail) but nothing is attached to it. For
        actions that need no network at all -- code scans.

        ``max_duration_seconds`` is enforced by killing the container, not by
        asking the tool to stop. A budget the tool could ignore is a number in
        a database, not a limit.

        ``stdin`` feeds a request body to the tool without it appearing in
        argv (D34). web.post needs this: a body on the command line is visible
        in the process table and in the ``tool_run.started`` audit payload,
        argv has a length limit a legitimate body can exceed, and curl's
        ``--data-binary @<value>`` reads a *file* unless the value is exactly
        ``-``. Feeding stdin lets the sigil stay fixed at ``@-``, so no body
        value can ever name a path.

        ``ca_cert_pem`` is the per-engagement CA the egress proxy signs its
        leaf with (D35). It is bind-mounted read-only at ``TOOL_CA_PATH`` so the
        tool can trust the proxy's TLS termination — the adapter passes
        ``--cacert TOOL_CA_PATH``. It is the *public* certificate only; no
        private key reaches the tool. Left off for a plain-HTTP or nmap run.

        ``tmpfs`` maps in-container paths to mount options for writable tmpfs
        mounts, over an otherwise read-only root (D36). The browser needs this:
        Chromium writes a profile and caches under its HOME and /tmp, and the
        rest of the root stays read-only. The mounts are ``mode=1777`` so the
        image's non-root user can write them; nothing sensitive lives on a
        tmpfs, and each is discarded with the container. nmap and curl pass
        none — a read-only root with no writable path is the tighter default,
        kept wherever it is enough.

        ``source_mounts`` maps host paths (files or directories) to
        in-container paths, each bind-mounted read-only (D43-5). Every prior
        read-only mount this sandbox has ever done was a single PEM file at a
        fixed path (``TOOL_CA_PATH``, the proxy's leaf cert/key) — this is the
        same primitive, extended two ways at once the first time a tool
        needed more: to a directory, not just a file (Semgrep's source tree,
        fetched by the control plane *outside* any sandbox — the container
        itself never holds a git credential or has network egress), and to
        more than one path at a time (the source tree and, separately, the
        pinned ruleset file Semgrep is told to run — two control-plane-owned
        inputs the container should not have to fetch or trust from anywhere
        else).

        ``deadline_helper`` (D65-A) is the in-container deadline: left out, it is the helper built
        from ``tool_gateway/deadline/``, whose sha256 is checked against ``SHA256SUMS`` here,
        before anything is created, on every call. A path uses that file instead (still checked
        against the same pin). ``None`` runs the command bare and labels the container
        ``cyberorch.deadline=none``; nothing in production passes it. The helper becomes the
        container's entrypoint -- an image's own ENTRYPOINT follows it -- and the run's deadline is
        the budget plus ``dh.SLACK_SECONDS``, so the control plane's own timeout fires first.

        ``stdout_cap_bytes`` / ``stderr_cap_bytes`` (K2b1) are how much of each stream is kept;
        left out, ``output_caps.SANDBOX_MAX_OUTPUT_BYTES`` and ``DEFAULT_STDERR_CAP_BYTES``. The
        output is read as it arrives (attached before start, like stdin); a stream that goes over
        its cap is cut there and flagged, and the container is killed. A cap that is not a positive
        int no larger than the maximum is refused (``NotStarted``) before anything is created.
        """
        stdout_cap = (output_caps.SANDBOX_MAX_OUTPUT_BYTES if stdout_cap_bytes is None
                      else stdout_cap_bytes)
        stderr_cap = (output_caps.DEFAULT_STDERR_CAP_BYTES if stderr_cap_bytes is None
                      else stderr_cap_bytes)
        for name, cap in (("stdout", stdout_cap), ("stderr", stderr_cap)):
            problem = output_caps.cap_problem(cap)
            if problem is not None:
                raise NotStarted(f"the {name} output cap is refused: {problem}")
        try:
            allowlist = validate_allowlist(network_allowlist)
        except ValueError as exc:
            # D69-NC-2 (R-d): an allowlist Docker cannot take is refused before anything exists,
            # so it is a start that provably did not happen -- the base ``NotStarted``, with the
            # message -- not a plain ValueError that no dispatch catches.
            raise NotStarted(str(exc)) from exc
        run_id = run_id or uuid.uuid4().hex[:12]
        owner = engagement_id or NO_OWNER
        # Everything up to the container's creation is "not started" if it fails (D58-7), whatever
        # shape the failure takes -- including the raw connection error a cached client raises once
        # its daemon has died, which the SDK does not wrap (D58 E6).
        helper = self._verified_helper(deadline_helper, source_mounts, tmpfs)
        with _daemon_errors_are_not_started():
            self.ensure_image()
            client = self.client()
            network = None if no_network else self.ensure_network(allowlist)
            image_entrypoint = self._image_entrypoint(client) if helper is not None else []
        deadline = dh.deadline_for(max_duration_seconds) if helper is not None else None
        container = None
        output_stream = None
        started = time.monotonic()
        ca_file: str | None = None
        volumes: dict[str, dict[str, str]] = {}
        if ca_cert_pem:
            # Public, so 0644: the tool runs as cap-dropped container root and
            # could not read a 0600 file owned by the host uid.
            ca_file = _write_public_tempfile(ca_cert_pem)
            volumes[ca_file] = {"bind": TOOL_CA_PATH, "mode": "ro"}
        for host_path, container_path in (source_mounts or {}).items():
            volumes[host_path] = {"bind": container_path, "mode": "ro"}
        if helper is not None:
            volumes[helper.path] = {"bind": dh.CONTAINER_PATH, "mode": "ro"}

        try:
            with _daemon_errors_are_not_started():
                container = client.containers.create(
                    image=self.image,
                    command=list(command),
                    # The helper first, the image's own entrypoint (if it has one) after it, then
                    # the command: Docker would have run entrypoint + command; this runs the same
                    # thing under the deadline. Absent when the caller opted out.
                    entrypoint=(None if helper is None else
                                [dh.CONTAINER_PATH, str(deadline), "--", *image_entrypoint]),
                    network="none" if network is None else network.name,
                    volumes=volumes,
                    # Writable tmpfs over a read-only root, for a tool that must
                    # write somewhere (the browser). Empty for nmap/curl.
                    tmpfs=dict(tmpfs) if tmpfs else None,
                    # Only opened when there is something to write. A container
                    # with an open stdin nobody closes is a container waiting.
                    stdin_open=stdin is not None,
                    # The tool must not be able to widen its own confinement.
                    cap_drop=["ALL"],
                    privileged=False,
                    security_opt=["no-new-privileges:true"],
                    read_only=True,
                    mem_limit=self.memory_limit,
                    pids_limit=self.pids_limit,
                    labels={"cyberorch.run_id": run_id, OWNER_LABEL: owner,
                            DEADLINE_LABEL: "none" if deadline is None else str(deadline)},
                )
            if network is not None:
                # Before start: a refused run has executed nothing.
                self._assert_exclusive(container, [network.name], owner)
            # Attached before start, not after: a container that runs to
            # completion between start() and attach() leaves the write with
            # nowhere to go, and the tool waits on a stdin that never closes
            # until the sandbox kills it.
            payload_socket = None
            if stdin is not None:
                payload_socket = container.attach_socket(
                    params={"stdin": 1, "stream": 1}
                )
            # The output, for the same reason (K2b1): an attach made after the container has
            # exited never returns (measured, docker SDK 7.2.0). Read as it arrives, each stream
            # up to its cap; logs=True also replays anything written before the attach took hold.
            output_stream = container.attach(stdout=True, stderr=True, stream=True, logs=True,
                                             demux=True)
            reader = _CappedReader(output_stream, container, stdout_cap, stderr_cap)

            self._start_container(container)
            reader.thread.start()

            if payload_socket is not None:
                raw = payload_socket._sock  # noqa: SLF001 - the SDK exposes no other handle
                try:
                    raw.sendall(stdin.encode("utf-8", "surrogatepass"))
                    # Without the shutdown the tool blocks reading a stdin that
                    # is never going to end, and the run dies on its deadline
                    # looking like a slow target.
                    raw.shutdown(socket.SHUT_WR)
                finally:
                    payload_socket.close()

            timed_out = False
            try:
                status = container.wait(timeout=max_duration_seconds)
                exit_code = int(status.get("StatusCode", -1))
            except Exception:
                # wait() raises on timeout (and on a lost connection). Either
                # way the container is still running and must not be left that
                # way: kill first, decide afterwards.
                timed_out = True
                exit_code = -1
                try:
                    container.kill()
                except (DockerException, NotFound):
                    pass

            duration = time.monotonic() - started
            reader.thread.join(READER_JOIN_SECONDS)
            gave_up = reader.thread.is_alive()
            if gave_up:
                # Stuck on a stream that has not ended: close it, and do not trust what was read.
                logger.warning("the output reader of container %s did not finish; closing it",
                               getattr(container, "short_id", "?"))
                output_stream.close()
                reader.thread.join(1.0)
            # A stream run() had to close may then look ended; what it held is still unknown.
            whole = reader.complete and not gave_up
            stdout_truncated = reader.truncated[0] or not whole
            stderr_truncated = reader.truncated[1] or not whole
            cap_hit = reader.cap_hit() or (None if whole else stdout_cap)
            stdout = bytes(reader.kept[0]).decode(errors="replace")
            stderr = bytes(reader.kept[1]).decode(errors="replace")

            if helper is not None and not timed_out:
                if exit_code == dh.EXIT_NOT_EXECUTABLE and _is_only_the_helpers_refusal(stderr):
                    raise ToolNotExecutable(
                        "the tool's command could not be executed; nothing of this run executed"
                    )
                if exit_code == dh.EXIT_DEADLINE and _ran_for_the_deadline(container, deadline):
                    # The helper's deadline, not the tool's own 124: Docker's clock says the
                    # container ran as long as the deadline. Same result as the control plane's
                    # own timeout -- a failed run.
                    timed_out, exit_code = True, -1

            return SandboxResult(
                exit_code=exit_code, stdout=stdout, stderr=stderr,
                timed_out=timed_out, duration_seconds=duration,
                network_allowlist=allowlist, image=self.image,
                stdout_truncated=stdout_truncated, stderr_truncated=stderr_truncated,
                output_cap_bytes=cap_hit,
            )
        finally:
            if output_stream is not None:
                with contextlib.suppress(Exception):
                    output_stream.close()
            # Teardown runs even when the run failed. A leaked container keeps
            # its namespace, and a leaked namespace keeps its route. The
            # network is shared and outlives the run by design, so it is left
            # for remove_network().
            if container is not None:
                try:
                    container.remove(force=True)
                except (DockerException, NotFound):
                    pass
            # The CA is public, but there is no reason to leave a copy of it on
            # the host after the run that mounted it is gone.
            if ca_file is not None:
                _unlink_all([ca_file])
