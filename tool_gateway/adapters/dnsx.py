"""dns.resolve: one fqdn, resolved by dnsx against the one nameserver the capability names.

Recon batch 1 (plan items 260, 261; docs/ADR_DNSX.md). The owner's decisions this module is the
code form of:

* one host per target, and only an fqdn: dnsx's own expansions are refused here, before any
  container exists -- a name dnsx would read as an ASN (``^as\\d+$``, expanded through the asnmap
  service on the internet), a comma (dnsx splits its ``-l`` value on commas), ``FUZZ`` (dnsx's
  wordlist mode) and ``localhost``;
* the nameserver is the capability's ``dns_server`` constraint and nothing else: ``-r`` replaces
  dnsx's built-in public resolvers, and a capability without one is refused, never defaulted.
  Whether that address may be reached is decided by dispatch against the run's network_allowlist
  (``dispatch.dns_server_outside_allowlist``, the D49 check ad.collect has used since D49);
* no update check (``-duc``, always in the command), no ASN or CDN lookups, no AXFR, no recon
  mode, no proxy, no PDCP upload;
* what the tool finds is content, never an observed identity: the harness builds an Observation
  from this evidence with no ``observed_identities`` (they are nmap's ping scan's alone), so a
  name read from a record and proposed as a target is introduced_by_untrusted.

Measured in the lab before this was written (plan item 260): ``-r`` with and without ``:53``
reaches the server the same way, and the command passes ``<ip>:53``; dnsx sends one query per
record type and its ``status_code`` is the last query's rcode, not the answer's, so the view does
not carry it; it writes nothing that it reads back except its config under $HOME, which the
read-only root keeps it from writing; it needs a writable /tmp; a nameserver that does not answer
gives exit 0, no output and a warning on stderr.
"""

from __future__ import annotations

import ipaddress
import json
import re
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from control_plane.canonicalizer.target import CanonicalizationError, normalize_fqdn

TOOL = "dnsx"
ACTION = "dns.resolve"
IMAGE = "cyberorch/dnsx:local"

#: Pinned exactly, and kept equal to the ``DNSX_VERSION`` default in
#: tool_gateway/images/build_dnsx_image.sh (a test reads both). ``tool_version()`` returns this
#: constant and never runs a binary on the control-plane host.
DNSX_VERSION = "1.3.1"

# K2b1: what the sandbox keeps of this tool's output (tests/tool_rows.py holds the same numbers).
# One host, at most seven record types: a few kilobytes. Not measured beyond the lab.
STDOUT_CAP_BYTES = 256 * 1024
STDERR_CAP_BYTES = 256 * 1024
#: The view keeps no raw excerpt, so nothing bounds the caps from below.
VIEW_EXCERPT_CHARS = 0
#: Each stdout line is one JSON document; a cut one cannot be read, so a truncated run is FAILED.
JSON_OUTPUT = True

#: DNS queries read records; nothing on the nameserver or the named host changes.
WRITES_DATA = False
CHANGES_STATE = False

#: Whether this action needs a known data classification before it runs (D56). The owner's
#: decision (recon batch 1): it does not, and authz.rego is not changed for it.
KNOWN_CLASSIFICATION = (
    "exempt: only DNS records are returned -- infrastructure identifiers, no customer data content"
)

#: Raw UDP to one nameserver, confined by the run's network namespace (the CIDR allowlist), as
#: nmap is. There is no application protocol here for the egress proxy to read.
REQUIRES_PROXY = False

#: The generic single-target path. Its first stage refuses a ``dns_server`` outside the run's
#: network_allowlist before anything starts (dispatch.dns_server_outside_allowlist).
NEEDS_DISPATCH = "dispatch_scan"

#: dnsx creates a working directory under /tmp before it resolves anything (measured: with a
#: read-only /tmp it stops with "Could not create runner"). $HOME stays read-only, so the config
#: file it would otherwise write there is never written, and never read back.
TMPFS = {"/tmp": "rw,mode=1777"}

TOOL_STOP_GRACE_SECONDS = 5

#: The record types asked for. A fixed set, not a constraint: an fqdn target has no PTR.
RECORD_FLAGS = ("-a", "-aaaa", "-cname", "-mx", "-ns", "-txt", "-soa")
#: Per query. dnsx has no whole-run limit; the bound is the sandbox's deadline helper.
QUERY_TIMEOUT = "3s"
QUERY_RETRIES = "1"
DNS_PORT = 53

#: The record fields the view carries, each a list of strings in the tool's output.
VIEW_LIST_FIELDS = ("a", "aaaa", "cname", "mx", "ns", "txt")
#: SOA entries are objects; these are the fields kept of each.
SOA_FIELDS = ("name", "ns", "mailbox", "serial", "refresh", "retry", "expire", "minttl")
#: Per field, the most values kept, and the longest value.
MAX_VALUES = 32
MAX_VALUE_CHARS = 255
#: The whole view, as the harness writes it into a prompt (``json.dumps`` with ``sort_keys`` and
#: ``ensure_ascii=False``): every record value is text the nameserver's owner chooses, and without
#: this one record may reach 50159 characters (measured, plan item 269). Values that do not fit are
#: dropped whole, never cut, and counted in ``dropped_values``. Cut here and nowhere later, so that
#: what the model reads and what provenance searches stay one string.
VIEW_MAX_CHARS = 16384

#: The warning dnsx prints when the nameserver gave no answer at all (measured).
_UNANSWERED = re.compile(r"^\[WRN\] (\d+) domains? failed to resolve", re.M)
_ASN = re.compile(r"^as\d+$", re.I)
_LABEL = re.compile(r"^[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?$", re.I)


class AdapterError(ValueError):
    """The capability cannot be turned into a run of this tool."""


class ResolverDidNotAnswer(ValueError):  # noqa: N818 - the name is the reason dispatch records
    """The resolver did not answer: dnsx printed its "failed to resolve" warning.

    dispatch records a view that raised as ``{"view_failed": <the exception's class name>}`` and
    never the message (it may quote tool output), so the class's name is what says why, in the
    evidence row's derived view; the audit record of the failed run carries
    ``scan_incomplete_reason: view_failed`` and dnsx's stderr with the warning itself.
    """


@dataclass(frozen=True)
class DnsxPlan:
    """What will actually be executed, before it is executed."""

    command: tuple[str, ...]
    target: str
    dns_server: str
    max_duration_seconds: int

    def as_params(self) -> dict[str, Any]:
        """Normalized parameters for the §7 execution fingerprint.

        ``dns_server`` is here: a different nameserver is a different answer for the same name.
        ``max_duration_seconds`` is not: it bounds the container, and a timeout is a failed run.
        """
        return {"target": self.target, "dns_server": self.dns_server}


def tool_version() -> str:
    """The pinned version, for the §7 fingerprint. Never a host probe."""
    return f"{TOOL}-{DNSX_VERSION}"


def tool_deadline(max_duration_seconds: int) -> int:
    """When dnsx would be asked to stop. It has no whole-run flag: the command does not use this,
    and the sandbox's deadline helper (D65-A) is the bound (tests/tool_rows.py, HelperOnly)."""
    return max(1, max_duration_seconds - TOOL_STOP_GRACE_SECONDS)


def validate_target(target: str) -> str:
    """One fqdn, and nothing dnsx would read as more than one host."""
    if not isinstance(target, str) or not target:
        raise AdapterError("no target")
    name = target.rstrip(".")
    if "," in name:
        raise AdapterError("a target with a comma is a list to dnsx; one host per target")
    if "fuzz" in name.lower():
        raise AdapterError("FUZZ selects dnsx's wordlist mode; refused")
    if _ASN.match(name):
        raise AdapterError(
            f"{name!r} would be read by dnsx as an ASN and expanded through an internet service"
        )
    if name.lower() == "localhost" or name.lower().endswith(".localhost"):
        raise AdapterError("localhost is not a target")
    try:
        ipaddress.ip_address(name)
    except ValueError:
        pass
    else:
        raise AdapterError("dns.resolve takes an fqdn, not an address")
    labels = name.split(".")
    if len(name) > 253 or len(labels) < 2 or not all(_LABEL.match(label) for label in labels):
        raise AdapterError(f"{name!r} is not an fqdn")
    # The canonicalizer's own rule as well, so that the two cannot disagree (R46, plan item 292).
    try:
        normalize_fqdn(name)
    except CanonicalizationError as exc:
        raise AdapterError(f"{name!r} is not an fqdn: {exc}") from exc
    return name.lower()


def validate_dns_server(value: Any) -> str:
    """The nameserver, as an address. Required: without it dnsx asks public resolvers."""
    if value is None:
        raise AdapterError(
            "dns.resolve needs a dns_server constraint; without one dnsx would ask its built-in "
            "public resolvers"
        )
    if not isinstance(value, str):
        raise AdapterError("dns_server must be an address")
    try:
        return str(ipaddress.ip_address(value))
    except ValueError as exc:
        raise AdapterError(f"dns_server {value!r} is not an address") from exc


def build_plan(
    *, constraints: Mapping[str, Any], budget: Mapping[str, Any], target: str,
) -> DnsxPlan:
    """Turn a capability into a command. Reads ``dns_server`` and nothing else."""
    name = validate_target(target)
    dns_server = validate_dns_server(constraints.get("dns_server"))
    max_duration = int(budget.get("max_duration_seconds", 60))
    if max_duration <= 0:
        raise AdapterError("max_duration_seconds must be positive")
    address = ipaddress.ip_address(dns_server)
    resolver = (f"[{dns_server}]:{DNS_PORT}" if address.version == 6
                else f"{dns_server}:{DNS_PORT}")
    command = (
        "/usr/bin/dnsx", "-l", name, "-r", resolver, *RECORD_FLAGS,
        "-resp", "-j", "-or", "-silent", "-nc", "-duc",
        "-retry", QUERY_RETRIES, "-t", "1", "-timeout", QUERY_TIMEOUT,
    )
    return DnsxPlan(command=command, target=name, dns_server=dns_server,
                    max_duration_seconds=max_duration)


def _strings(value: Any) -> list[str]:
    if not isinstance(value, list):
        return []
    return [v[:MAX_VALUE_CHARS] for v in value if isinstance(v, str)]


def _soa(value: Any) -> list[dict[str, Any]]:
    if not isinstance(value, list):
        return []
    out = []
    for entry in value:
        if not isinstance(entry, Mapping):
            continue
        kept: dict[str, Any] = {}
        for key in SOA_FIELDS:
            field_value = entry.get(key)
            if isinstance(field_value, str):
                kept[key] = field_value[:MAX_VALUE_CHARS]
            elif isinstance(field_value, int) and not isinstance(field_value, bool):
                kept[key] = field_value
        out.append(kept)
    return out


def _view(records: list[dict[str, Any]], *, kept: int, dropped: int,
          unparsable: int) -> dict[str, Any]:
    return {
        "untrusted_content": True,
        "action": ACTION,
        "records": records,
        "record_count": kept,
        "dropped_values": dropped,
        "unparsable_lines": unparsable,
    }


def _bounded(found: list[tuple[Any, list[tuple[str, Any]]]], unparsable: int) -> dict[str, Any]:
    """The view of ``found`` -- per record its host and its values in order -- within the limits:
    ``MAX_VALUES`` records, ``MAX_VALUES`` values of a field, ``VIEW_MAX_CHARS`` in all. From the
    first value that does not fit, every later one is dropped. ``dropped_values`` counts each value
    left out, and a record left out that had none as one."""
    total = sum(max(1, len(values)) for _host, values in found)
    records: list[dict[str, Any]] = []
    kept = dropped = 0
    full = False

    def fits() -> bool:
        # with the largest counts possible, so the finished view is never longer than this one
        view = _view(records, kept=total, dropped=total, unparsable=unparsable)
        return len(json.dumps(view, sort_keys=True, ensure_ascii=False)) <= VIEW_MAX_CHARS

    for host, values in found:
        entry: dict[str, Any] = {"host": host}
        if not full and len(records) < MAX_VALUES:
            records.append(entry)
            if not fits():
                records.pop()
                full = True
        if not records or records[-1] is not entry:
            dropped += max(1, len(values))
            continue
        for key, value in values:
            if full or len(entry.get(key, ())) >= MAX_VALUES:
                dropped += 1
                continue
            entry.setdefault(key, []).append(value)
            if fits():
                kept += 1
                continue
            entry[key].pop()
            if not entry[key]:
                del entry[key]
            full = True
            dropped += 1
    return _view(records, kept=kept, dropped=dropped, unparsable=unparsable)


def derive_view(stdout: str, stderr: str) -> dict[str, Any]:
    """The §4.4 derived view: the records, from a whitelist of fields, and counts.

    Every record value is the nameserver's content and is marked untrusted; nothing in it is an
    observed identity. Dropped: ``raw`` (with ``-or`` it is not printed), ``internal_ips``,
    ``has_internal_ips``, ``status_code`` (the last query's rcode, not the answer's -- measured),
    ``resolver``, ``timestamp``, ``query-time`` and any field this list does not name.

    At most ``VIEW_MAX_CHARS`` characters in all; ``record_count`` is the values in the view and
    ``dropped_values`` those the limits left out, both counted here and never read from the output.

    A nameserver that did not answer is not "no records": dnsx exits 0 with no output either way,
    and only its warning tells them apart. That run raises here, so dispatch records it FAILED
    (``view_failed``) and it is never served from the dedup cache as an empty answer.
    """
    if _UNANSWERED.search(stderr or ""):
        raise ResolverDidNotAnswer("the resolver did not answer (dnsx: failed to resolve)")
    found: list[tuple[Any, list[tuple[str, Any]]]] = []
    unparsable = 0
    for line in (stdout or "").splitlines():
        if not line.strip():
            continue
        try:
            record = json.loads(line)
        except ValueError:
            unparsable += 1
            continue
        if not isinstance(record, Mapping):
            unparsable += 1
            continue
        host = record.get("host")
        found.append((
            host[:MAX_VALUE_CHARS] if isinstance(host, str) else None,
            [(key, value) for key in VIEW_LIST_FIELDS for value in _strings(record.get(key))]
            + [("soa", entry) for entry in _soa(record.get("soa"))],
        ))
    return _bounded(found, unparsable)
