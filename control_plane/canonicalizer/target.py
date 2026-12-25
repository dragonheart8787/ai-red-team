"""Target normalization (§4.1, §5).

Turns the ``target`` block of an Action Proposal into a canonical form that the
resolvers and the execution fingerprint (§7) can both rely on.

Two rules shape this module:

* **It never resolves anything.** No DNS, no connections, no enrichment. A
  normalizer that resolved names would be manufacturing ``network_binding``
  values, and §8.9/I8 is explicit that finding out where packets go is not the
  same as being authorized to send them. Whatever binding the proposal carries
  is passed through untouched and is never consulted for authorization.
* **Ambiguity is an error, not a guess.** A target that cannot be normalized
  raises :class:`CanonicalizationError` rather than being normalized to
  something plausible; I10 wants authorization-critical attributes to fail
  closed when they are unclear.
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Mapping
from dataclasses import dataclass
from encodings.idna import nameprep
from typing import Any
from urllib.parse import urlsplit, urlunsplit

# Identity types accepted here mirror the scope object types in §4.1.5.
IDENTITY_TYPES = frozenset({"fqdn", "ip", "cidr", "url", "repo", "ad_domain"})

_LABEL = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")
_DEFAULT_PORTS = {"http": 80, "https": 443}

#: A last label that makes a resolver read the whole as an address: ``127.1``, ``0x7f.1``,
#: ``2130706433`` (R46, plan item 292). No public name ends in one.
_NUMBER = re.compile(r"[0-9]+|0x[0-9a-f]*")

#: The characters IDNA takes for the dot between two labels.
_DOTS = re.compile("[.\u3002\uff0e\uff61]")


class CanonicalizationError(ValueError):
    """The target cannot be normalized, so no action may proceed on it."""


@dataclass(frozen=True)
class LogicalIdentity:
    """What the target *is* — the thing authorization is granted against."""

    type: str
    value: str


@dataclass(frozen=True)
class NetworkBinding:
    """Where packets would go. Routing information only (§8.9).

    Deliberately not part of :attr:`CanonicalTarget.normalized`: two proposals
    against the same host are the same execution even if DNS handed back a
    different address in between.
    """

    ip: str | None = None
    resolved_at: str | None = None
    dns_ttl: int | None = None


@dataclass(frozen=True)
class CanonicalTarget:
    logical_identity: LogicalIdentity
    network_binding: NetworkBinding | None
    port: int | None
    path: str | None

    @property
    def normalized(self) -> str:
        """Stable string form, used in the §7 execution fingerprint."""
        base = f"{self.logical_identity.type}:{self.logical_identity.value}"
        if self.port is not None:
            base += f":{self.port}"
        if self.path:
            base += self.path
        return base

    @property
    def address_count(self) -> int:
        """How many addresses this target names (§4.6 ``max_targets``, I3).

        The number the policy compares against the requested budget. It exists
        because D11 watched a capability recording ``max_targets: 1`` execute a
        scan against 256 addresses: a ``cidr`` target is one *identity* and one
        proposal, and the count of things it touches was nowhere in the input.

        A property rather than a stored field, so it cannot drift from the
        identity it describes.

        **Everything that is not a cidr counts as one, and that is a statement
        about the identity, not about reachability.** An fqdn may resolve to
        any number of addresses; this module never resolves anything (§8.9/I8),
        so it does not know and must not pretend to. One name is one target.
        A budget meant to bound how many *hosts* a name reaches is not a thing
        this field can provide, and reading it that way would be the v0.2 bug
        where discovery quietly widened scope.
        """
        if self.logical_identity.type != "cidr":
            return 1
        return ipaddress.ip_network(self.logical_identity.value).num_addresses

    def as_dict(self) -> dict[str, Any]:
        return {
            "logical_identity": {
                "type": self.logical_identity.type,
                "value": self.logical_identity.value,
            },
            "network_binding": (
                {
                    "ip": self.network_binding.ip,
                    "resolved_at": self.network_binding.resolved_at,
                    "dns_ttl": self.network_binding.dns_ttl,
                }
                if self.network_binding
                else None
            ),
            "port": self.port,
            "path": self.path,
            "normalized": self.normalized,
            "address_count": self.address_count,
        }


def normalize_fqdn(value: str) -> str:
    """Lowercase, drop the root dot, punycode any non-ASCII labels.

    Rejects anything that parses as an IP literal: an address reached through
    a name is still an address, and §4.1.5 keeps those two authorization types
    apart.

    What comes out is asked again (R46, plan item 292): the encoding turns ``１２７.0.0.1`` into an
    address, and a resolver reads ``127.1`` as one, which ``ipaddress`` does not. So a name whose
    last label is a number, decimal or ``0x``, is refused, whether or not it makes an address.
    """
    host = value.strip().rstrip(".").lower()
    if not host:
        raise CanonicalizationError("empty fqdn")
    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        raise CanonicalizationError(f"{value!r} is an IP literal, not an fqdn")

    labels = host.split(".")
    out = []
    for label in labels:
        if not label:
            raise CanonicalizationError(f"empty label in fqdn {value!r}")
        if not label.isascii():
            try:
                label = label.encode("idna").decode("ascii")
            except UnicodeError as exc:
                raise CanonicalizationError(f"cannot encode label {label!r}: {exc}") from exc
        if not _LABEL.match(label):
            raise CanonicalizationError(f"invalid label {label!r} in fqdn {value!r}")
        out.append(label)
    name = ".".join(out)
    if _reads_as_address(name):
        raise CanonicalizationError(f"{value!r} may be read as an address, not an fqdn")
    return name


def _is_address(text: str) -> bool:
    try:
        ipaddress.ip_address(text)
    except ValueError:
        return False
    return True


def _reads_as_address(name: str) -> bool:
    """The rule of R46, on a name as :func:`normalize_fqdn` is about to return it: an address, or a
    last label that is all digits, or ``0x`` and any number of hex digits."""
    return _is_address(name) or _NUMBER.fullmatch(name.rsplit(".", 1)[-1]) is not None


def may_be_read_as_address(text: str) -> bool:
    """The same rule, asked of a value that is not a normalized name and does not become one
    (``ad.collect``'s domain, plan item 298): its case, the dots IDNA knows, full-width digits and
    dots at the end are read as a resolver would read them. It says nothing else about the value;
    a label the preparation refuses is no number."""
    name = ".".join(_prepared(label) for label in _DOTS.split(text.strip())).rstrip(".")
    return bool(name) and _reads_as_address(name)


def _prepared(label: str) -> str:
    try:
        return nameprep(label)
    except UnicodeError:
        return label


def address_spelled(text: str) -> str | None:
    """The IPv4 address a resolver would read ``text`` as, however it is spelled, or ``None``.

    For recognising an address in text nobody vouches for (``127.1``, ``0x7f.1``, full-width
    digits), never for making a target of it: :func:`normalize_fqdn` refuses those spellings and
    :func:`normalize_ip` takes the ordinary one only. ``inet_aton``'s rules, on the string alone:
    one to four parts, decimal, octal or hexadecimal, the last filling what is left.
    """
    try:
        parts = nameprep(text.strip()).replace("\u3002", ".").rstrip(".").split(".")
    except UnicodeError:
        return None
    if len(parts) > 4:
        return None
    numbers = []
    for part in parts:
        if re.fullmatch(r"0x[0-9a-f]+", part):
            numbers.append(int(part, 16))
        elif re.fullmatch(r"0[0-7]*", part):
            numbers.append(int(part, 8))
        elif re.fullmatch(r"[1-9][0-9]*", part):
            numbers.append(int(part))
        else:
            return None
    *head, last = numbers
    if any(number > 255 for number in head) or last >= 256 ** (4 - len(head)):
        return None
    for place, number in enumerate(head):
        last += number << (8 * (3 - place))
    return str(ipaddress.IPv4Address(last))


def normalize_ip(value: str) -> str:
    try:
        return str(ipaddress.ip_address(value.strip()))
    except ValueError as exc:
        raise CanonicalizationError(f"invalid ip {value!r}: {exc}") from exc


def normalize_cidr(value: str) -> str:
    """Parse a network, refusing one written as a host address plus a prefix.

    Strict. ``10.79.0.2/24`` raises rather than becoming ``10.79.0.0/24``,
    which is what it used to do — silently, via ``strict=False``.

    That was this module's own rule broken in its own file: "Ambiguity is an
    error, not a guess." ``10.79.0.2/24`` has two readings, the host and the
    network, and masking the host bits picks the wider one. D11 followed that
    all the way through the pipeline: a proposal naming ``10.79.0.2/24``
    normalized to the whole ``/24``, was authorized against a scope object
    covering it, and produced ``nmap ... 10.79.0.0/24`` — 256 addresses from a
    target block that reads as one host.

    Widening is the wrong direction to be wrong in, so the ambiguity is
    refused. A caller that means the network passes the network address; a
    caller that means the host passes ``ip`` or a ``/32``.
    """
    text = value.strip()
    try:
        network = ipaddress.ip_network(text, strict=True)
    except ValueError as exc:
        # strict=True raises for both malformed input and host bits set, and
        # the two deserve different explanations: one is a typo, the other is
        # a request that would be answered by scanning more than it names.
        try:
            relaxed = ipaddress.ip_network(text, strict=False)
        except ValueError:
            raise CanonicalizationError(f"invalid cidr {value!r}: {exc}") from exc
        raise CanonicalizationError(
            f"cidr {value!r} has host bits set. It is ambiguous between one "
            f"host and the {relaxed.num_addresses}-address network "
            f"{relaxed}, and normalizing it would pick the wider reading. "
            f"Pass {relaxed} for the network, or the bare address for the host."
        ) from exc
    return str(network)


def normalize_path(path: str | None) -> str | None:
    """Collapse duplicate slashes and resolve dot segments.

    ``/api/../admin`` and ``/admin`` must not be two different targets, or a
    path-scoped constraint could be sidestepped by spelling it differently.
    """
    if path is None or path == "":
        return None
    raw = path if path.startswith("/") else "/" + path
    trailing = raw.endswith("/") and raw != "/"
    segments: list[str] = []
    for segment in raw.split("/"):
        if segment in ("", "."):
            continue
        if segment == "..":
            if segments:
                segments.pop()
            continue
        segments.append(segment)
    out = "/" + "/".join(segments)
    if trailing and out != "/":
        out += "/"
    return out


def normalize_url(value: str) -> tuple[str, int | None, str | None]:
    """Return (canonical url, port, path)."""
    parts = urlsplit(value.strip())
    scheme = parts.scheme.lower()
    if scheme not in _DEFAULT_PORTS:
        raise CanonicalizationError(f"unsupported url scheme {parts.scheme!r}")
    if not parts.hostname:
        raise CanonicalizationError(f"url {value!r} has no host")

    try:
        host = normalize_ip(parts.hostname)
        host_repr = f"[{host}]" if ":" in host else host
    except CanonicalizationError:
        host = normalize_fqdn(parts.hostname)
        host_repr = host

    try:
        port = parts.port
    except ValueError as exc:
        raise CanonicalizationError(f"invalid port in url {value!r}: {exc}") from exc
    if port == _DEFAULT_PORTS[scheme]:
        port = None

    path = normalize_path(parts.path)
    netloc = host_repr if port is None else f"{host_repr}:{port}"
    canonical = urlunsplit((scheme, netloc, path or "/", "", ""))
    return canonical, port or _DEFAULT_PORTS[scheme], path


def normalize_target(target: Mapping[str, Any]) -> CanonicalTarget:
    """Normalize a §4.1 ``target`` block."""
    identity = target.get("logical_identity")
    if not isinstance(identity, Mapping):
        raise CanonicalizationError("target.logical_identity is missing")

    itype = identity.get("type")
    ivalue = identity.get("value")
    if itype not in IDENTITY_TYPES:
        raise CanonicalizationError(f"unknown logical_identity.type {itype!r}")
    if not isinstance(ivalue, str) or not ivalue.strip():
        raise CanonicalizationError("logical_identity.value must be a non-empty string")

    port = target.get("port")
    if port is not None:
        if not isinstance(port, int) or isinstance(port, bool) or not 0 < port < 65536:
            raise CanonicalizationError(f"invalid port {port!r}")
    path = normalize_path(target.get("path"))

    if itype == "fqdn":
        value = normalize_fqdn(ivalue)
    elif itype == "ip":
        value = normalize_ip(ivalue)
    elif itype == "cidr":
        value = normalize_cidr(ivalue)
    elif itype == "url":
        value, url_port, url_path = normalize_url(ivalue)
        port = port if port is not None else url_port
        path = path if path is not None else url_path
    else:  # repo, ad_domain — opaque identifiers, compared verbatim
        value = ivalue.strip()

    binding_raw = target.get("network_binding")
    binding = None
    if isinstance(binding_raw, Mapping):
        ip = binding_raw.get("ip")
        binding = NetworkBinding(
            # Normalized for readability only; nothing reads this for a decision.
            ip=normalize_ip(ip) if isinstance(ip, str) and ip else None,
            resolved_at=binding_raw.get("resolved_at"),
            dns_ttl=binding_raw.get("dns_ttl"),
        )

    return CanonicalTarget(
        logical_identity=LogicalIdentity(type=itype, value=value),
        network_binding=binding,
        port=port,
        path=path,
    )


# ---------------------------------------------------------------------------
# Scope object values (§4.1.5) — D16
# ---------------------------------------------------------------------------

def canonicalize_scope_value(scope_type: str, value: str) -> str:
    """Canonicalize the ``value`` of a scope object, or refuse it.

    The same rules :func:`normalize_target` applies to a proposal's target,
    applied to the registry entry that authorizes one. Until D16 they were
    applied only to the target: ``register_scope_object`` stored ``value``
    verbatim, so ``cidr 10.20.0.5/24`` could sit in the Scope Registry meaning
    whichever of its two readings the reader happened to take — the D11-5
    ambiguity, on the side of the boundary that grants permission rather than
    the side that asks for it.

    Refusing at registration rather than at lookup is the point. An Engagement
    Manager writing a scope object is the one party who knows what was meant;
    every later reader is guessing. And a value that cannot be parsed has to be
    handled *somewhere*, so leaving it in the table pushes that obligation onto
    every query, which is how D15's mutation test found a fail-open branch:
    flipping ``scope_covers_target``'s parse failure to ``return True`` left
    the whole suite green, because a scope object nobody could parse was a
    state nothing tested.

    One asymmetry against :func:`normalize_target`, and it is deliberate.
    ``fqdn`` scope objects may carry a leading ``*.`` — §4.1.5 writes patterns
    like ``*.customer-a.com`` and ``scope_covers_target`` implements them — so
    the wildcard is accepted here and rejected there. A target is one host; a
    scope is a set.
    """
    if not isinstance(value, str):
        raise CanonicalizationError(
            f"scope object value must be a string, got {type(value).__name__}"
        )
    text = value.strip()
    if not text:
        raise CanonicalizationError("scope object value must not be empty")

    if scope_type == "cidr":
        return normalize_cidr(text)
    if scope_type == "ip":
        return normalize_ip(text)
    if scope_type == "fqdn":
        if text.startswith("*."):
            return "*." + normalize_fqdn(text[2:])
        return normalize_fqdn(text)
    if scope_type == "url":
        return normalize_url(text)[0]
    if scope_type in ("repo", "ad_domain"):
        # Opaque identifiers, compared verbatim — the same treatment
        # normalize_target gives them. Nothing to canonicalize beyond the
        # whitespace already stripped, and inventing a normalization for a
        # value the system only ever compares for equality would change what
        # matches without anyone deciding it should.
        return text

    raise CanonicalizationError(
        f"unknown scope object type {scope_type!r}; expected one of "
        f"{sorted(IDENTITY_TYPES)}"
    )


def scope_value_is_canonical(scope_type: str, value: str) -> bool:
    """Whether a stored scope object value parses at all.

    The read-path half of the same question, as a predicate rather than an
    exception, because :func:`scope_covers_target` answers "does this cover
    that" and has no business raising.
    """
    try:
        canonicalize_scope_value(scope_type, value)
    except CanonicalizationError:
        return False
    return True
