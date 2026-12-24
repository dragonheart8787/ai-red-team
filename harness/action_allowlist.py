"""The harness's action allowlist (D69-6, option A').

The harness offers the roles two actions and, by default, no others::

    network.scan   network.recon

Since D69-TOOLS T1 (plan item 269) there is a second closed constant, :data:`OPTIONAL_ACTIONS`:
actions a run may be started with, by name, through its registration. The default is none, and with
none every function here answers as it did before. ``dns.resolve`` is offered on an ``fqdn`` scope
object for an ``fqdn`` target; ``web.get`` (T2, plan item 274) on a ``cidr`` scope object for an
``ip`` target (:data:`OPTIONAL_SCOPE_TYPES`, :data:`OPTIONAL_TARGET_TYPES`), at a port of the
registration's list and a path :func:`check_web_request` accepts; ``http.fingerprint`` (T3, plan
item 279) where web.get is, under the same rules, once :func:`check_source_evidence` finds that the
harness has given it the evidence to read.
The checks learn what a run turned on from the run's own :class:`RefusalCounter`, made with it.

``ad.collect``, ``code.scan``, ``code.secrets`` and the other ``web.*`` actions are outside it.
The list is a closed constant, not configuration: the first production harness runs the
two actions whose failure modes D68 measured, and widening it is a decision for a person
to take in a later stage, not a value to read from a file at start-up.

Three things live here, and they are the whole of H2:

* :data:`ALLOWED_ACTIONS`, the list itself;
* :func:`candidates_from_scope_objects`, which turns registry rows into the candidates a
  role is offered, with each row's ``allowed_actions`` filtered to the list. A row left
  with no action is not offered at all -- a candidate whose actions are all outside the
  list is not a choice, and offering it with an empty ``allowed_actions`` would invite a
  role to pick an action nobody offered;
* :func:`check_task_action` and :func:`check_proposal_action`, the two checks a caller
  runs *before* it reaches the control plane -- the first before ``create_task``, the
  second before ``propose_action``. They are checks, not calls: nothing in this module
  creates a task, claims one or proposes an action.

The filter and the checks say the same thing twice on purpose. The filter means a role
is never shown an action the harness will not run; the checks mean that a role which
names one anyway -- a model that ignored its candidates, a payload assembled by hand, a
future backend that validates less -- is refused in this process rather than in the
Authorization Resolver.

A refusal is **counted, not retried**: the caller records it and moves on. It never asks
the role again with the same inputs, because a role that returned an action outside the
list once has no new information that would make the second answer better, and a retry
loop is how a quiet refusal becomes a busy one. What a refusal records is a reason code
from :data:`REASON_CODES`, the action and the target type, each from a closed set and ``other`` for
anything else (D69-DISCLOSE, plan item 287): no model-produced string reaches a refusal record, so
none can reach a prompt or a ``result_summary`` through one. The counter also keeps the replies a
role refused by its own rules, with their closed codes, apart from the checks' refusals.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from types import MappingProxyType
from typing import Any

from agents.llm.supervisor_base import SUPERVISOR_REFUSAL_CODES
from agents.llm.worker_base import (
    ACTION_TARGET_TYPES,
    HTTP_FINGERPRINT,
    REFUSAL_OTHER,
    TARGET_TYPES,
    WEB_REQUEST_ACTIONS,
    WORKER_REFUSAL_CODES,
    ScopeCandidate,
    web_path_accepted,
)

#: The closed allowlist. Not configuration, not read from the database, not widened at
#: run time. D69-6 (A').
ALLOWED_ACTIONS: tuple[str, ...] = ("network.scan", "network.recon")

#: The closed set a run may turn on besides :data:`ALLOWED_ACTIONS`, each by name (D69-TOOLS T1,
#: plan item 269). None is on by default. Not configuration either: what a registration may name.
OPTIONAL_ACTIONS: tuple[str, ...] = ("dns.resolve", "web.get", "http.fingerprint")
#: The target types an optional action is offered for; any other is refused. web.get takes no
#: ``fqdn``: what the egress proxy would resolve a name to is not verified (plan item 274). Defined
#: once, in ``worker_base``, for this check and for what a role is shown (plan item 287).
OPTIONAL_TARGET_TYPES: Mapping[str, tuple[str, ...]] = ACTION_TARGET_TYPES
#: The scope-object types an optional action is offered on. web.get's target-side network comes from
#: a cidr scope object (``control_plane.scheduler.allowlist.derive_block``).
OPTIONAL_SCOPE_TYPES: Mapping[str, tuple[str, ...]] = MappingProxyType(
    {"dns.resolve": ("fqdn",), "web.get": ("cidr",), "http.fingerprint": ("cidr",)})

#: Where a proposal's target holds the evidence an http.fingerprint reads.
SOURCE_EVIDENCE_KEY = "source_evidence_id"

#: Which check refused. The Supervisor side plans tasks; the Worker side proposes actions.
SIDE_TASK = "task"
SIDE_PROPOSAL = "proposal"
SIDES: tuple[str, ...] = (SIDE_TASK, SIDE_PROPOSAL)
#: A whole reply of the Supervisor's (plan item 287): not a check of this module's.
SIDE_PLAN = "plan"
#: The codes of a reply its role refused by its own rules, by side; ``other`` for anything else.
REPLY_CODES: Mapping[str, tuple[str, ...]] = MappingProxyType(
    {SIDE_PLAN: SUPERVISOR_REFUSAL_CODES, SIDE_PROPOSAL: WORKER_REFUSAL_CODES})

#: The closed vocabulary of refusal reasons. A record carries one of these, never text a
#: model wrote.
REASON_ACTION_NOT_ALLOWED = "action_not_in_allowlist"
REASON_ACTION_MISSING = "action_missing"
REASON_CODES: tuple[str, ...] = (REASON_ACTION_NOT_ALLOWED, REASON_ACTION_MISSING)
# H4: one more reason, appended below so the tuple above stays exactly as H2 wrote it.
REASON_CIDR_WITHOUT_PREFIX = "cidr_without_prefix"
REASON_CODES = (*REASON_CODES, REASON_CIDR_WITHOUT_PREFIX)
REASON_TARGET_NOT_CANONICAL = "target_not_canonical"
REASON_CODES = (*REASON_CODES, REASON_TARGET_NOT_CANONICAL)
# D69-TOOLS T1 (plan item 269): an optional action named for a target type it is not offered for.
REASON_TARGET_TYPE_NOT_ALLOWED = "target_type_not_allowed"
REASON_CODES = (*REASON_CODES, REASON_TARGET_TYPE_NOT_ALLOWED)

# D69-TOOLS T2 (plan item 274): a web.get for a port that is not registered, or for no port; and one
# for a path that is not accepted, or for no path.
REASON_PORT_NOT_ALLOWED = "port_not_allowed"
REASON_PATH_NOT_ALLOWED = "path_not_allowed"
REASON_CODES = (*REASON_CODES, REASON_PORT_NOT_ALLOWED, REASON_PATH_NOT_ALLOWED)
# D69-TOOLS T3 (plan item 279): an http.fingerprint for which there is no web.get evidence to read.
REASON_SOURCE_NOT_FOUND = "source_evidence_not_found"
REASON_CODES = (*REASON_CODES, REASON_SOURCE_NOT_FOUND)


def offered_actions(optional: tuple[str, ...] = ()) -> tuple[str, ...]:
    """:data:`ALLOWED_ACTIONS`, then the optional actions this run turned on. A name outside
    :data:`OPTIONAL_ACTIONS`, a repeated one, or anything but a tuple is a ``ValueError``."""
    if not isinstance(optional, tuple):
        raise ValueError(f"the optional actions are a tuple, not {type(optional).__name__}")
    for name in optional:
        if name not in OPTIONAL_ACTIONS:
            raise ValueError(f"{name!r} is not one of the optional actions {OPTIONAL_ACTIONS}")
    if len(set(optional)) != len(optional):
        raise ValueError("an optional action is named twice")
    return (*ALLOWED_ACTIONS, *optional)


def _type_offered(action: str, type_: object) -> bool:
    return action not in OPTIONAL_TARGET_TYPES or type_ in OPTIONAL_TARGET_TYPES[action]


def _scope_offered(action: str, type_: object) -> bool:
    return action not in OPTIONAL_SCOPE_TYPES or type_ in OPTIONAL_SCOPE_TYPES[action]


@dataclass(frozen=True)
class ActionCheck:
    """The answer of one check: allowed, or refused with a reason code."""

    allowed: bool
    reason: str | None = None


@dataclass(frozen=True)
class Refusal:
    """One refusal as the record and the Supervisor get it: closed values, and the engagement."""

    engagement_id: str | None
    side: str
    action: str
    target_type: str
    reason: str


def _one_of(value: object, closed: tuple[str, ...]) -> str:
    return value if isinstance(value, str) and value in closed else REFUSAL_OTHER


def _type_of(target: object) -> object:
    identity = target.get("logical_identity") if isinstance(target, Mapping) else None
    return identity.get("type") if isinstance(identity, Mapping) else None


class RefusalCounter:
    """Counts refusals, one entry each, by side and reason code.

    Deliberately not a logger and not a store: it holds a count and the pairs it counted,
    so a caller can report "this many refusals, of these kinds" without keeping anything a
    model produced. :meth:`record` refuses a reason outside :data:`REASON_CODES`, which is
    what keeps the vocabulary closed rather than merely conventional.

    One counter belongs to one run, and it carries the optional actions that run was started with
    (``optional``, none by default) and the ports web.get may name (``web_ports``): the checks
    below are given the counter and nothing else of the run, and without a counter they know the
    two default actions only.
    """

    def __init__(self, *, optional: tuple[str, ...] = (), web_ports: tuple[int, ...] = ()) -> None:
        offered_actions(optional)                       # a name outside the closed set raises
        self.optional = optional
        self.web_ports = web_ports
        self._entries: list[tuple[str, str]] = []
        self._facts: list[Refusal] = []
        #: The engagement being worked for, set by the adapter (plan item 287).
        self.engagement_id: str | None = None
        self._about: tuple[object, object] = (None, None)

    def about(self, action: object, target: object) -> None:
        """What the checks that follow are asked of (plan item 287): a refusal is recorded with its
        action and its target's type. Whoever asks the checks says it, before the first."""
        self._about = (action, _type_of(target))

    def record(self, *, side: str, reason: str) -> None:
        if side not in SIDES:
            raise ValueError(f"unknown side {side!r}; expected one of {list(SIDES)}")
        if reason not in REASON_CODES:
            raise ValueError(
                f"{reason!r} is not one of the closed refusal reasons {list(REASON_CODES)}"
            )
        self._entries.append((side, reason))
        self._keep(side, reason, *self._about)

    def record_reply(self, *, side: str, reason: object, action: object = None,
                     target_type: object = None) -> None:
        """A reply its role refused whole (plan item 287): in :meth:`facts`, and in neither
        :meth:`entries` nor :attr:`total`, which count this module's checks."""
        self._keep(side, _one_of(reason, REPLY_CODES[side]), action, target_type)

    def _keep(self, side: str, reason: str, action: object, target_type: object) -> None:
        self._facts.append(Refusal(
            self.engagement_id, side, _one_of(action, (*ALLOWED_ACTIONS, *OPTIONAL_ACTIONS)),
            _one_of(target_type, TARGET_TYPES), reason))

    def facts(self) -> tuple[Refusal, ...]:
        """Every refusal in the order it happened, the checks' and the replies' (plan item 287)."""
        return tuple(self._facts)

    @property
    def total(self) -> int:
        return len(self._entries)

    def count(self, *, side: str | None = None, reason: str | None = None) -> int:
        """How many refusals match ``side`` and ``reason``; either omitted means any."""
        return sum(
            1
            for entry_side, entry_reason in self._entries
            if (side is None or entry_side == side)
            and (reason is None or entry_reason == reason)
        )

    def entries(self) -> tuple[tuple[str, str], ...]:
        """The refusals in the order they happened, as ``(side, reason)`` pairs."""
        return tuple(self._entries)


def _refused(counter: RefusalCounter | None, *, side: str, reason: str) -> ActionCheck:
    if counter is not None:
        counter.record(side=side, reason=reason)
    return ActionCheck(allowed=False, reason=reason)


def candidates_from_scope_objects(
    scope_objects: Iterable[Any], *, optional: tuple[str, ...] = (),
    web_ports: tuple[int, ...] = (),
) -> tuple[ScopeCandidate, ...]:
    """The candidates a role may be offered, from the registry's live scope objects.

    Pure: it reads the rows it is given and returns candidates. No database, no clock, no
    model. Each row keeps only the actions on :data:`ALLOWED_ACTIONS`, in the row's own
    order; a row left with none is left out entirely. ``optional`` names the optional actions this
    run turned on; one is kept only on a row of a type it is offered on. ``web_ports`` goes on the
    candidates that offer web.get or http.fingerprint.
    """
    names = offered_actions(optional)
    offered: list[ScopeCandidate] = []
    for scope_object in scope_objects:
        actions = tuple(a for a in tuple(scope_object.allowed_actions) if a in ALLOWED_ACTIONS)
        if optional:
            actions = tuple(a for a in tuple(scope_object.allowed_actions)
                            if a in names and _scope_offered(a, scope_object.type))
        if not actions:
            continue
        offered.append(ScopeCandidate(
            scope_object_id=scope_object.scope_object_id,
            type=scope_object.type,
            value=scope_object.value,
            allowed_actions=actions,
            web_ports=web_ports if set(WEB_REQUEST_ACTIONS) & set(actions) else (),
            target_types=tuple((action, OPTIONAL_TARGET_TYPES[action]) for action in actions
                               if action in OPTIONAL_TARGET_TYPES),
        ))
    return tuple(offered)


def _turned_on(action: str, counter: RefusalCounter | None) -> bool:
    return counter is not None and action in counter.optional


def check_target_type(action: Any, target: Any, *, side: str,
                      counter: RefusalCounter | None = None) -> ActionCheck:
    """Refuse an optional action named for a target type it is not offered for.

    Run on both sides, right after the action's own check: a scope object of the right type does not
    keep a model from naming a target of another. Any other action passes; its target is judged
    where it always was.
    """
    identity = target.get("logical_identity") if isinstance(target, Mapping) else None
    type_ = identity.get("type") if isinstance(identity, Mapping) else None
    if not _type_offered(action, type_):
        return _refused(counter, side=side, reason=REASON_TARGET_TYPE_NOT_ALLOWED)
    return ActionCheck(allowed=True, reason=None)


def check_web_request(action: Any, target: Any, *,
                      counter: RefusalCounter | None = None) -> ActionCheck:
    """Refuse a web.get proposal whose port is not one the run registered, or whose path is not
    accepted (D69-TOOLS T2, plan item 274); the same of an http.fingerprint (T3, plan item 279).
    Any other action passes.

    The Worker's reply is held to the same two in ``BaseWorker._to_proposal``; here they are asked
    of the proposal itself, whoever made it, and counted. No port or no path is refused too.
    """
    if action not in WEB_REQUEST_ACTIONS:
        return ActionCheck(allowed=True, reason=None)
    asked = target if isinstance(target, Mapping) else {}
    port = asked.get("port")
    if type(port) is not int or counter is None or port not in counter.web_ports:
        return _refused(counter, side=SIDE_PROPOSAL, reason=REASON_PORT_NOT_ALLOWED)
    if not web_path_accepted(asked.get("path")):
        return _refused(counter, side=SIDE_PROPOSAL, reason=REASON_PATH_NOT_ALLOWED)
    return ActionCheck(allowed=True, reason=None)


def check_source_evidence(action: Any, target: Any, *,
                          counter: RefusalCounter | None = None) -> ActionCheck:
    """Refuse an http.fingerprint proposal with no evidence to read (T3, plan item 279).

    The id is the harness's own: ``LoopAdapter.work`` has dropped whatever the proposal carried and
    written what it found, or nothing. Any other action passes.
    """
    if action != HTTP_FINGERPRINT:
        return ActionCheck(allowed=True, reason=None)
    if not isinstance(target, Mapping) or not target.get(SOURCE_EVIDENCE_KEY):
        return _refused(counter, side=SIDE_PROPOSAL, reason=REASON_SOURCE_NOT_FOUND)
    return ActionCheck(allowed=True, reason=None)


def check_task_action(action: Any, *, counter: RefusalCounter | None = None) -> ActionCheck:
    """Refuse a Supervisor-planned task whose action is outside the allowlist.

    Run before ``create_task``, on the action of each task the Supervisor returned. A
    refusal is counted and the task is not created; the Supervisor is not asked again.
    """
    if not isinstance(action, str) or not action:
        return _refused(counter, side=SIDE_TASK, reason=REASON_ACTION_MISSING)
    if _turned_on(action, counter):
        return ActionCheck(allowed=True, reason=None)
    if action not in ALLOWED_ACTIONS:
        return _refused(counter, side=SIDE_TASK, reason=REASON_ACTION_NOT_ALLOWED)
    return ActionCheck(allowed=True, reason=None)


def check_proposal_action(action: Any, *, counter: RefusalCounter | None = None) -> ActionCheck:
    """Refuse a Worker proposal whose action is outside the allowlist.

    Run before ``propose_action``, on the action of the proposal the Worker returned. A
    refusal is counted and nothing is proposed; the Worker is not asked again.
    """
    if not isinstance(action, str) or not action:
        return _refused(counter, side=SIDE_PROPOSAL, reason=REASON_ACTION_MISSING)
    if _turned_on(action, counter):
        return ActionCheck(allowed=True, reason=None)
    if action not in ALLOWED_ACTIONS:
        return _refused(counter, side=SIDE_PROPOSAL, reason=REASON_ACTION_NOT_ALLOWED)
    return ActionCheck(allowed=True, reason=None)
