"""The one form of a policy document, and how what it names is compared (D69-GUARD V20 to V22).

Publishing and reading use the same function, :func:`problems`: what could be published and what is
enforced cannot come apart. A document that says something nobody can read used to be published
without a word and to deny nothing; now it is refused, and one that is already stored makes every
action of the engagements it applies to DENY (``policy_document_invalid``).

:func:`judge` answers what the Rego cannot: whether the target and a denied entry overlap, whether
every allow list covers the target, whether a data class is a denied one however it is written. The
Rego decides; an answer that is missing or ``None`` is a DENY there. No database, no network.

**The names of actions are those of ``tool_gateway.registry.ADAPTERS``.** Taking an action out of it
makes every stored document that names it a document with a problem: deal with the documents first
(``docs/NEW_TOOL_ONBOARDING.md``).
"""

from __future__ import annotations

import ipaddress
import math
import re
from collections.abc import Iterable, Mapping, Sequence
from functools import cache
from typing import Any

from control_plane.canonicalizer.containment import identity_contains, url_host
from control_plane.canonicalizer.target import (
    CanonicalizationError,
    canonicalize_scope_value,
    normalize_fqdn,
)

TARGETS, CLASSES, NAMES = ("scope_allow", "scope_deny"), ("data_deny",), ("goal_fit_actions",)
SWITCHES = ("task_relation_enforce", "goal_fit_enforce")
KEYS = frozenset({*TARGETS, *CLASSES, *NAMES, *SWITCHES, "rate_limit", "actions"})
VALUES = ("ALLOW", "DENY", "INHERIT")
DATA_CLASS = re.compile(r"[a-z][a-z0-9_]*")
#: The one pattern a list of targets may have, and ``scope_deny`` only: nothing is allowed.
EVERYTHING = "*"


@cache
def registered_actions() -> frozenset[str]:
    from tool_gateway.registry import ADAPTERS  # the registry imports what imports this module

    return frozenset(ADAPTERS)


# -- the form -------------------------------------------------------------------------------------


def problems(document: Any) -> tuple[str, ...]:
    """What is wrong with the document, one sentence each beginning with the field. Empty: nothing.

    A key whose value is null has no opinion, as if it were not there, except a switch: that is
    true or false. Never raises."""
    if not isinstance(document, Mapping):
        return (f"the document must be an object, not {document!r}",)
    found = [f"{key} is no key of a policy document; the keys are {', '.join(sorted(KEYS))}"
             for key in sorted(set(map(str, document)) - KEYS)]
    for key in (*TARGETS, *CLASSES, *NAMES):
        entries = document.get(key)
        if entries is None:
            continue
        if not isinstance(entries, list):
            found.append(f"{key} must be a list, not {entries!r}")
            continue
        for entry in entries:
            found += _entry(key, entry)
    actions = document.get("actions")
    if isinstance(actions, Mapping):
        for name, value in actions.items():
            found += _action("actions", name)
            if not isinstance(value, str) or value not in VALUES:
                found.append(f"actions.{name} must be one of {', '.join(VALUES)}, not {value!r}")
    elif actions is not None:
        found.append(f"actions must be an object, not {actions!r}")
    rate = document.get("rate_limit")
    if rate is not None and not _is_rate(rate):
        found.append(f"rate_limit must be a finite number of 0 or more, not {rate!r}")
    found += [f"{key} must be a boolean (true or false), not {document[key]!r}"
              for key in SWITCHES if key in document and not isinstance(document[key], bool)]
    return tuple(found)


def _is_rate(value: Any) -> bool:
    if isinstance(value, bool) or not isinstance(value, int | float):
        return False
    try:
        return math.isfinite(value) and value >= 0
    except OverflowError:
        return False


def _entry(key: str, entry: Any) -> list[str]:
    if key in NAMES:
        return _action(key, entry)
    if key in CLASSES:
        good = isinstance(entry, str) and DATA_CLASS.fullmatch(entry.lower()) is not None
        return [] if good else [f"{key}: {entry!r} is no data class (letters, digits and _)"]
    if key == "scope_deny" and entry == EVERYTHING:
        return []
    try:
        target_of(entry)
    except ValueError as exc:
        return [f"{key}: {entry!r} {exc}"]
    return []


def _action(key: str, name: Any) -> list[str]:
    known = registered_actions()
    if isinstance(name, str) and name in known:
        return []
    if isinstance(name, str) and name.endswith("*"):
        matching = sorted(a for a in known if a.startswith(name[:-1]))
        return [f"{key}: {name!r} is a pattern; write the names: {', '.join(matching) or 'none'}"]
    return [f"{key}: {name!r} is no registered action"]


def target_of(entry: Any) -> tuple[str, str]:
    """``(type, value)`` of an entry of ``scope_allow`` or ``scope_deny``; raises ``ValueError``."""
    if not isinstance(entry, str):
        raise ValueError("is no text")
    if entry != entry.strip():
        raise ValueError("has a space at an end")
    for kind in ("ip", "cidr", "url", "fqdn"):
        try:
            value = canonicalize_scope_value(kind, entry)
        except ValueError:               # CanonicalizationError is one, and urlsplit's own
            continue
        if kind in ("ip", "cidr") and _network(value) != ipaddress.ip_network(value):
            raise ValueError("is an IPv4 address written as IPv6, or has a zone; write the address")
        if kind == "fqdn" and not re.search("[a-z]", value.rsplit(".", 1)[-1]):
            raise ValueError("is neither an address nor a name")
        return kind, value
    hint = "; write a network, such as 10.83.0.0/24" if entry.endswith(".*") else ""
    raise ValueError(f"is no address, network, name or URL{hint}")


# -- the comparison -------------------------------------------------------------------------------


def class_key(value: Any) -> str | None:
    """A data class in its one form, or ``None``. For ``data_deny`` ONLY, on both sides of it.

    Whether a lower tier saw a class the customer did not declare is asked of the texts as they
    were written (``non_authoritative_sensitivity``): one form there would make an observed ``PII``
    beside a registered ``pii`` the same, and take the question to a person away."""
    if not isinstance(value, str):
        return None
    form = re.sub(r"[\s-]+", "_", value.strip().lower())
    return form if DATA_CLASS.fullmatch(form) else None


def _network(value: str) -> ipaddress.IPv4Network | ipaddress.IPv6Network:
    """The network, without a zone, and as IPv4 where it is IPv4 written as IPv6."""
    net = ipaddress.ip_network(re.sub("%[^/]*", "", value), strict=False)
    mapped = net.network_address.ipv4_mapped if net.version == 6 else None
    if mapped is not None and net.prefixlen >= 96:
        return ipaddress.ip_network(f"{mapped}/{net.prefixlen - 96}")
    return net


def _places(kind: str, value: str) -> tuple[tuple[str, str], ...]:
    """Where a target or an entry is, as networks and names. Raises ``ValueError`` if it cannot be
    told, as of a repository that is no URL.

    A URL and a repository are on their host: which path is inside which is decided nowhere on the
    platform. A directory's domain is the name and every host below it."""
    if kind in ("url", "repo"):
        kind, value = url_host(value)
    if kind in ("ip", "cidr"):
        return (("cidr", str(_network(value))),)
    if kind == "ad_domain":
        name = normalize_fqdn(value)
        return ("fqdn", name), ("fqdn", f"*.{name}")
    if kind != "fqdn":
        raise CanonicalizationError("names no host")
    return ((kind, value),)


def overlaps(entry: str, kind: str, value: str) -> bool:
    """Whether the denied ``entry`` and the target have anything in common, in either direction."""
    if entry == EVERYTHING:
        return True
    return any([identity_contains(*mine, *theirs) or identity_contains(*theirs, *mine)
                for mine in _places(*target_of(entry)) for theirs in _places(kind, value)])


def covers(entry: str, kind: str, value: str) -> bool:
    """Whether the allowed ``entry`` has the whole target in it. A directory's domain is asked for
    by its name; a repository by its URL."""
    if kind == "ad_domain":
        kind, value = "fqdn", normalize_fqdn(value)
    elif kind == "repo":
        kind, value = "url", canonicalize_scope_value("url", value)
    return identity_contains(*target_of(entry), kind, value)


def _told(answer) -> bool | None:
    try:
        return answer()
    except ValueError:
        return None


def judge(*, kind: str, value: str, deny: Iterable[str],
          allow_lists: Sequence[Iterable[str]], classes: Iterable[Any],
          data_deny: Iterable[str]) -> dict[str, bool | None]:
    """The answers the Rego asks for; ``None`` is "cannot be told".

    ``allow_lists`` are the lists as they were written, one for each document that has one, and the
    target has to be in every one: ``10.0.0.0/8`` and ``10.83.0.0/16`` have no text in common."""
    forbidden = {class_key(c) for c in data_deny}
    return {
        "deny_overlap": _told(lambda: any([overlaps(e, kind, value) for e in deny])),
        "allow_covered": _told(lambda: all(
            [any([covers(e, kind, value) for e in one]) for one in allow_lists])),
        "data_denied": bool(forbidden) and any(
            key is None or key in forbidden for key in map(class_key, classes)),
    }
