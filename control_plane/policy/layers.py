"""Publishing and loading policy layers (§4.5).

The Policy Pack lives in ``policy_layers``, and until now nothing could write to
it. Every test that needed an Emergency Overlay published one with a raw
``INSERT``, including the stateful test's ``emergency_tighten`` rule — which
means the mechanism I2 rests on was exercised only as a column, never as an
operation. That is the same shape as the kill switch D8 found and the credential
cascade D9 found: enforced, and unreachable.

Three functions, and each later one is why the earlier is worth having:

:func:`publish_policy_layer`
    The operation. Validates, inserts, audits.
:func:`load_effective_policy`
    Reads the stored layers and merges them into an :class:`EffectivePolicy`.
:func:`list_effective_policy_layers`
    Reports the rows behind that merge, and where each came from.

The third was added at D14, after DEFERRED 11.1 had happened twice. A merged
policy says ``network.scan: DENY`` and nothing about which of nineteen rows
said so, which is fine until the answer is surprising — and then the only tool
is SQL against ``policy_layers``. The listing and the merge share one selection
predicate (``_APPLICABLE``) rather than each having its own, because two
answers that can disagree about what is in force is worse than one answer that
is hard to read.

The loader deserves a note, because its absence was itself a finding. Before
this, ``policy_layers`` was read by exactly one thing — ``current_policy_version``
— and only for its ``max(id)``. The policy actually enforced was built in Python
by whichever caller was constructing the pipeline, layer objects and all. So the
stored Policy Pack and the enforced policy were two different artifacts that
happened to be described by the same section of the design, and publishing an
overlay could not have changed a decision no matter how correct the write was.

That makes "publish an overlay and assert the merged policy tightened" the test
worth writing, and it needs a loader to be writable at all.

Role: ``cyberorch_app``, matching the existing grants — ``registry_admin`` holds
nothing on ``policy_layers`` and is not involved. That asymmetry against the
registries is deliberate rather than an oversight. §5's separation exists so the
component that classifies a resource cannot also be the component that acts on
it; the Policy Pack is not a classification of any resource, and its safety comes
from a different mechanism: the overlay can only tighten, enforced both here and
by a database CHECK constraint.
"""

from __future__ import annotations

import json
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, replace
from typing import Any

from sqlalchemy import Connection, text

from control_plane.audit.logger import record_audit
from control_plane.policy.document import class_key, problems
from control_plane.policy.merge import (
    INHERIT,
    LAYER_ORDER,
    EffectivePolicy,
    EmergencyOverlayError,
    InvalidDocument,
    PolicyLayer,
    allow_lists_of,
    intersect_allow,
    merge_policy,
    resolve_action,
    validate_emergency_overlay,
)
from control_plane.state.db import assert_global_policy_admin

EMERGENCY_OVERLAY = "emergency_overlay"

#: How a layer's reach is reported. A word, not an inference from a null column.
GLOBAL = "global"
ENGAGEMENT = "engagement"
#: A layer with a NULL ``engagement_id`` that names a customer (ACCEPTANCE 5.35). Stored
#: like a global row, so a reader who inferred scope from the null column would call it
#: global -- the D11-6 confusion -- and it applies to one customer's engagements only.
CUSTOMER = "customer"


class PolicyLayerError(ValueError):
    """Raised when a layer cannot be published as described."""


def publish_policy_layer(
    conn: Connection,
    *,
    engagement_id: str | None,
    layer: str,
    version: int,
    document: Mapping[str, Any],
    actor: str,
    scoped_to_engagement: bool = False,
    customer_id: str | None = None,
    dry_run: bool = False,
) -> int:
    """Publish one policy layer, or refuse (§4.5).

    **``dry_run=True`` publishes nothing.** Every check runs exactly as for a real publication --
    the code's validation, the tighten-only rule of an overlay, the global-admin connection, and
    the database's own CHECK constraints, by attempting the INSERT inside a savepoint that is
    rolled back -- and then the row is gone. No audit record is written (a dry run is not a
    publication), no layer becomes active, and the policy version does not move. The one trace is
    a consumed value of the id sequence, which only means that the real publication's id will not
    be the next number. Returns ``0`` (there is no id).

    ``scoped_to_engagement`` decides whether the layer applies globally
    (``engagement_id IS NULL``, which is how baseline and emergency layers reach
    every engagement) or only to this one. It is an explicit argument rather
    than inferred from ``engagement_id`` so that "publish globally" is always a
    deliberate act.

    **A global layer needs the ``global_policy_admin`` connection (5.37, D54).** It applies
    to every engagement, so writing one is not the runtime role's to do: the database
    refuses ``cyberorch_app`` an INSERT without an engagement, and this function says so by
    name instead of leaving the caller with an RLS error. Such a call passes
    ``engagement_id=None`` and a connection opened as ``global_policy_admin`` -- in practice
    ``scripts/manage_global_policy.py``. An engagement-scoped layer is unchanged: it is
    written on the ordinary engagement connection.

    Returns the new row's id, which is what ``current_policy_version`` reports
    once this layer is active, so a caller can record what it published against.

    The emergency overlay's tighten-only rule is checked here *and* by a CHECK
    constraint on the table. The duplication is the point: the constraint is
    what makes the guarantee true regardless of which code path writes, and this
    check is what turns a constraint violation into an error naming the field.
    A test asserts that bypassing this function still hits the constraint, so
    the API is not the only thing standing between an overlay and an ALLOW.
    """
    if layer not in LAYER_ORDER:
        raise PolicyLayerError(
            f"unknown policy layer {layer!r}; expected one of {LAYER_ORDER}"
        )
    if not actor:
        raise PolicyLayerError("policy layer writes must name an actor (§4.4)")
    if scoped_to_engagement and not engagement_id:
        raise PolicyLayerError("an engagement-scoped layer must name its engagement_id")
    if layer == "customer" and not scoped_to_engagement and not customer_id:
        # ACCEPTANCE 5.35. A row with neither an engagement nor a customer applies to every
        # engagement of every customer, so a 'customer' layer published without naming one
        # would be the cross-customer leak again, reached by omission. Confined to a single
        # engagement it is harmless, so that case is left alone.
        raise PolicyLayerError(
            "a customer layer published globally must name its customer_id: without one it "
            "would apply to every customer's engagements (ACCEPTANCE 5.35)"
        )

    _refuse_malformed(layer, document)

    if not scoped_to_engagement:
        # Checked after the validation above so a malformed request is still reported as one.
        assert_global_policy_admin(conn)

    insert = text("""
        INSERT INTO policy_layers (layer, version, engagement_id, customer_id,
                                   document, active)
        VALUES (:layer, :version, :eid, :cid, CAST(:doc AS jsonb), TRUE)
        RETURNING id
    """)
    params = {
        "layer": layer, "version": version,
        "eid": engagement_id if scoped_to_engagement else None,
        "cid": customer_id,
        "doc": json.dumps(dict(document), sort_keys=True),
    }
    if dry_run:
        attempt = conn.begin_nested()
        try:
            conn.execute(insert, params)
        finally:
            attempt.rollback()
        return 0
    row_id = conn.execute(insert, params).scalar_one()

    # D11-7: a layer published globally is a global operation, so its audit
    # record is global too (engagement_id NULL, readable by global_auditor)
    # rather than scoped to whichever engagement the publisher happened to be in.
    # That mis-scoping is exactly what left "published by: unknown" in the D11
    # live run.
    record_audit(
        engagement_id=engagement_id if scoped_to_engagement else None,
        scope="engagement" if scoped_to_engagement else "global",
        actor=actor,
        event_type="policy_layer.published", subject_type="policy_layer",
        subject_id=str(row_id), decision="DENY" if layer == EMERGENCY_OVERLAY else None,
        payload={
            "layer": layer,
            "version": version,
            "scope": "engagement" if scoped_to_engagement else "global",
            "customer_id": customer_id,
            # The document itself, not a summary. An overlay published during an
            # incident is exactly the record someone will want to read back
            # literally, and "what was in it" is not reconstructible from a
            # count of its keys.
            "document": dict(document),
            "policy_version": row_id,
            # null is "not looked at": the connection that writes a global layer does not read the
            # registry, and is given no right to for the sake of a warning.
            "unseen_data_classes": unseen_data_classes(
                conn, document, engagement_id=engagement_id) if scoped_to_engagement else None,
        },
    )
    return row_id


def _refuse_malformed(layer: str, document: Any) -> None:
    """Raise unless this document may be published in this layer.

    An overlay that would relax something is told so first, and by its own error
    (``EmergencyOverlayError``, which callers may want to catch separately). Then the one form
    (D69-GUARD V20): every fault the document has, in one error."""
    if (layer == EMERGENCY_OVERLAY and isinstance(document, Mapping)
            and isinstance(document.get("actions") or {}, Mapping)):
        validate_emergency_overlay(document)
    wrong = problems(document)
    if wrong:
        raise PolicyLayerError("this is no policy document: " + "; ".join(wrong))


def unseen_data_classes(
    conn: Connection, document: Mapping[str, Any], *, engagement_id: str
) -> list[str]:
    """The classes of ``data_deny`` that no metadata record of this engagement has ever had: a
    warning that a name may be misspelled, and no reason to refuse."""
    named = document.get("data_deny") or []
    if not named:
        return []
    seen = conn.execute(text("SELECT DISTINCT unnest(data_class) FROM metadata_registry "
                             "WHERE engagement_id = :eid"), {"eid": engagement_id}).scalars()
    known = {class_key(one) for one in seen}
    return [one for one in named if class_key(one) not in known]


def deactivate_policy_layer(
    conn: Connection, *, engagement_id: str | None = None, layer_id: int, actor: str
) -> bool:
    """Retire a layer. Soft, like the registries.

    **A global layer is retired by ``global_policy_admin`` only (5.37, D54).** Retiring an
    emergency overlay is a relaxation, and it used to be reachable from any engagement's
    runtime connection. The database now refuses that; this function raises first, naming the
    connection that is needed. ``engagement_id`` is for an engagement-scoped layer and may be
    left out for a global one. A layer the connection cannot see (an engagement-scoped row
    from the global role, or another engagement's) reports ``False``, like an absent one.

    This does not revoke capabilities directly, and removing a layer can only
    widen the effective policy — allow lists intersect, deny lists union, rate
    limits take the minimum — so nothing outstanding becomes more permissive
    than it already was.

    Outstanding capabilities are still revoked on their next heartbeat, though,
    and it is worth being precise about why rather than claiming they are not:
    ``current_policy_version`` is the maximum id over *active* layers, so
    retiring the highest one lowers it and the recorded version no longer
    matches. Over-revoking on a widening is the harmless direction; see
    ``current_policy_version`` for why it is left that way.
    """
    if not actor:
        raise PolicyLayerError("policy layer writes must name an actor (§4.4)")

    before = conn.execute(
        text("SELECT layer, version, document, engagement_id FROM policy_layers "
             "WHERE id = :lid AND active IS TRUE"),
        {"lid": layer_id},
    ).mappings().one_or_none()
    if before is None:
        return False
    if before["engagement_id"] is None:
        assert_global_policy_admin(conn)

    retired = conn.execute(
        text("UPDATE policy_layers SET active = FALSE WHERE id = :lid"),
        {"lid": layer_id},
    ).rowcount
    if retired != 1:
        # Row-level security can hide a row from an UPDATE that the SELECT above saw. Never
        # audit a retirement that did not happen.
        return False
    # D11-7: deactivating a global layer is a global operation. The layer's own
    # engagement_id decides — NULL means it was global — not the engagement the
    # deactivator is connected through.
    layer_is_global = before["engagement_id"] is None
    record_audit(
        engagement_id=None if layer_is_global else engagement_id,
        scope="global" if layer_is_global else "engagement",
        actor=actor,
        event_type="policy_layer.deactivated", subject_type="policy_layer",
        subject_id=str(layer_id),
        payload={
            "layer": before["layer"], "version": before["version"],
            "document": before["document"],
            "note": "widening only; capabilities are not revoked",
        },
    )
    return True


def _combine(name: str, layers: list[PolicyLayer]) -> PolicyLayer:
    """Fold every active row of one layer name into a single layer.

    Uses the same algebra as :func:`merge_policy` — allow lists intersect, deny
    lists union, rate limits take the minimum, actions resolve DENY-dominant —
    so combining rows can only tighten, never relax.

    That direction is the whole reason this exists rather than "latest row
    wins". Rows of one layer name can arrive at two scopes: a global emergency
    overlay (``engagement_id IS NULL``) and one scoped to a single engagement.
    Under latest-wins, publishing an empty engagement-scoped overlay would
    *mask* the global overlay it shadowed — a way to escape a global tightening
    by publishing something laxer underneath it, which is precisely what §4.5
    says the overlay must never permit. Combining cannot mask.

    The cost is that republishing a layer accumulates instead of replacing it.
    That is the safe direction to be wrong in, and :func:`deactivate_policy_layer`
    is how a layer is actually retired.
    """
    if not layers:
        return PolicyLayer(name=name)
    return PolicyLayer(
        name=name,
        scope_allow=intersect_allow(layer.scope_allow for layer in layers),
        scope_deny=frozenset().union(*(layer.scope_deny for layer in layers)),
        data_deny=frozenset().union(*(layer.data_deny for layer in layers)),
        rate_limit=min(layer.rate_limit for layer in layers),
        actions={
            key: resolve_action([layer.actions.get(key, INHERIT) for layer in layers])
            for key in {k for layer in layers for k in layer.actions}
        },
        task_relation_enforce=any(layer.task_relation_enforce for layer in layers),
        goal_fit_enforce=any(layer.goal_fit_enforce for layer in layers),
        goal_fit_actions=frozenset().union(*(layer.goal_fit_actions for layer in layers)),
        invalid=tuple(one for layer in layers for one in layer.invalid),
        allow_lists=tuple(one for layer in layers for one in allow_lists_of(layer)),
    )


#: The one place the "which layers apply here" question is answered in SQL.
#:
#: Extracted at D14 so ``load_effective_policy`` and
#: ``list_effective_policy_layers`` cannot describe different sets. That is
#: DEFERRED 11.1's second binding constraint, and it is a constraint rather than
#: a preference: a listing that shows a different set from the one being
#: enforced is worse than no listing at all, because it will be believed.
#:
#: Sharing the predicate makes divergence impossible by construction rather than
#: by discipline. ``test_the_listing_returns_exactly_the_rows_the_merge_consumed``
#: still watches the statements ``load_effective_policy`` actually issues, so a
#: future edit that stops using this helper is caught rather than assumed away.
#:
#: **Three readers, one predicate (D54).** ``current_policy_version`` in the broker had kept
#: a hand-written copy of the first two lines of this WHERE, which the two functions above
#: never noticed because nothing tied it to them. It now calls :func:`max_applicable_layer_id`
#: below, and ``test_one_predicate_feeds_every_reader`` fails on any other read of the table.
#:
#: **Customer scope (ACCEPTANCE 5.35).** A layer that names a ``customer_id`` applies only to
#: engagements of that customer, whatever the layer is called; one that names none applies as
#: before. Before D54 this clause did not exist, and a ``customer`` layer published for one
#: customer was in force for every engagement in the database (executed: an ``ALLOW`` for
#: ``CUST-ALPHA`` turned ``DENY`` into ``ALLOW`` for a ``CUST-BETA`` engagement). The
#: engagement's own customer comes from its row; ``:cust`` supplies it only for the one caller
#: whose row does not exist yet (``create_engagement`` computing the version it is about to
#: store). An engagement that has no row and is given no customer matches no customer-scoped
#: layer -- fail closed, never "everyone's".
#:
#: **The frozen baseline (ACCEPTANCE 5.20, D54).** §4.5: the global baseline is frozen when an
#: engagement is created, and only the emergency overlay reaches an open engagement afterwards.
#: Decided: only the *global baseline* freezes (``layer = 'baseline_global'`` with a NULL
#: ``engagement_id``); customer layers, engagement layers and the overlay stay live. A frozen
#: engagement (``baseline_frozen_through`` set) is governed by the baseline rows that were in
#: force at its freeze point, in ``policy_change_seq`` order: published before it, and either
#: still active or retired *after* it. A baseline published later never reaches it, tightening or
#: widening; one retired later is still in force for it. ``NULL`` means no freeze was recorded and
#: the row is judged as it always was (``active``) -- absent means unknown, never "frozen at 0".
#: This is one extra clause on one category of row, in this one statement; the merge, the
#: listing and the policy version all read it from here.
_FROZEN_POINT = (
    "(SELECT e.baseline_frozen_through FROM engagements e WHERE e.engagement_id = :eid)"
)
_IS_GLOBAL_BASELINE = "layer = 'baseline_global' AND engagement_id IS NULL"
_ELIGIBLE = """(engagement_id IS NULL OR engagement_id = :eid)
      AND (customer_id IS NULL
           OR customer_id = COALESCE(
                (SELECT e.customer_id FROM engagements e WHERE e.engagement_id = :eid),
                :cust))"""

_APPLICABLE = f"""
    FROM policy_layers
    WHERE {_ELIGIBLE}
      AND CASE
            WHEN {_IS_GLOBAL_BASELINE} AND {_FROZEN_POINT} IS NOT NULL
              THEN COALESCE(created_seq, 0) < {_FROZEN_POINT}
                   AND (active IS TRUE OR deactivated_seq > {_FROZEN_POINT})
            ELSE active IS TRUE
          END
"""


def _select_applicable(
    conn: Connection, engagement_id: str, columns: str, *, customer_id: str | None = None,
):
    return conn.execute(
        text(f"SELECT {columns} {_APPLICABLE} ORDER BY id"),
        {"eid": engagement_id, "cust": customer_id},
    ).mappings().all()


def max_applicable_layer_id(
    conn: Connection, engagement_id: str, *, customer_id: str | None = None,
) -> int:
    """The highest id among the layers in force here -- the policy version (§4.5).

    Exists so the broker's ``current_policy_version`` reads the same set the merge and the
    listing do, from the same predicate, instead of describing it a second time.
    """
    return conn.execute(
        text(f"SELECT coalesce(max(id), 0) {_APPLICABLE}"),
        {"eid": engagement_id, "cust": customer_id},
    ).scalar_one()


def _as_stored(document: Any) -> Any:
    """The document to show. A row written past :func:`publish_policy_layer` may hold no object."""
    return dict(document) if isinstance(document, Mapping) else document


@dataclass(frozen=True)
class EffectiveLayer:
    """One row that is currently in force, as the merge sees it.

    ``scope`` is a field rather than something a reader derives from
    ``engagement_id`` being null. DEFERRED 11.1's third constraint: the whole
    D11-6 failure was a global layer read as though it were the engagement's
    own, and "you can tell because the other column is empty" is exactly the
    inference that failed.
    """

    id: int
    layer: str
    version: int
    scope: str
    engagement_id: str | None
    customer_id: str | None
    document: Mapping[str, Any]
    created_at: Any
    published_by: str | None
    published_at: Any
    attribution_note: str | None = None
    #: Retired, and in force here all the same: a global baseline this engagement froze with. It can
    #: no longer be taken out of this engagement's policy; a new engagement does not have it.
    retired: bool = False
    #: Why the document is none (:func:`control_plane.policy.document.problems`): one such layer
    #: makes every action here DENY.
    problems: tuple[str, ...] = ()

    @property
    def is_global(self) -> bool:
        return self.scope == GLOBAL

    def as_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "layer": self.layer,
            "version": self.version,
            "scope": self.scope,
            "engagement_id": self.engagement_id,
            "customer_id": self.customer_id,
            "document": _as_stored(self.document),
            "created_at": self.created_at,
            "published_by": self.published_by,
            "published_at": self.published_at,
            "attribution_note": self.attribution_note,
            "retired": self.retired,
            "problems": list(self.problems),
        }


def list_effective_policy_layers(
    conn: Connection, engagement_id: str
) -> tuple[EffectiveLayer, ...]:
    """Which layers are in force here, and where each came from (D14, 11.1).

    The operation D11-6 needed twice and did not have. ``load_effective_policy``
    answers "what is the policy" — ``network.scan: DENY`` — and nothing about
    why; ``current_policy_version`` answers with a number. Both were built on
    rows reachable only by writing SQL against ``policy_layers``, so "why is
    this engagement denied" was answerable by someone who already knew the
    schema and by nobody else. Twice: once in the D11 live run, and again in
    D12.5 when a container snapshot rolled the same nineteen rows back.

    **It reports; it does not decide.** No merge happens here and no judgement
    about what *should* be in force. The rows come from the same predicate
    ``load_effective_policy`` selects on, and the merged answer still comes from
    that function. A second implementation of §4.5's algebra that could disagree
    with the first would be worse than the unreadable state this replaces.

    **Attribution is honest about what it cannot say.** ``published_by`` comes
    from the ``policy_layer.published`` audit row, which is RLS-scoped to the
    engagement whose connection wrote it (§8.6, I4). For a global layer that is
    usually a different engagement, so the record is invisible from here — and
    the listing says so in ``attribution_note`` rather than leaving the field
    blank. A blank would read as "nobody published it", which is false and is
    precisely the confusion D11-7 is about. This function does not fix D11-7;
    it declines to hide it.

    Read-only, over the connection it is handed. No new grant: ``policy_layers``
    and ``audit_log`` are already readable by ``cyberorch_app``.
    """
    rows = _select_applicable(
        conn, engagement_id,
        "id, layer, version, engagement_id, customer_id, document, created_at, active",
    )
    attribution = _publication_audit(conn, [row["id"] for row in rows])

    layers: list[EffectiveLayer] = []
    for row in rows:
        is_global = row["engagement_id"] is None
        is_customer = is_global and row["customer_id"] is not None
        published = attribution.get(row["id"])
        note = None
        if published is None:
            note = (
                "the publication audit record is not visible from this "
                "engagement" + (
                    "; a global layer is normally published from another one, "
                    "and audit_log is scoped per engagement (DEFERRED 11.2)"
                    if is_global else ""
                )
            )
        layers.append(EffectiveLayer(
            id=row["id"], layer=row["layer"], version=row["version"],
            scope=CUSTOMER if is_customer else (GLOBAL if is_global else ENGAGEMENT),
            engagement_id=row["engagement_id"], customer_id=row["customer_id"],
            document=row["document"], created_at=row["created_at"],
            retired=not row["active"], problems=problems(row["document"]),
            published_by=published["actor"] if published else None,
            published_at=published["ts"] if published else None,
            attribution_note=note,
        ))
    return tuple(layers)


def _publication_audit(
    conn: Connection, layer_ids: list[int]
) -> dict[int, Mapping[str, Any]]:
    """Who published each layer, for the ids whose audit row is visible here.

    Deliberately returns nothing for the rest rather than a placeholder. RLS
    decides what is visible and this function does not argue with it.
    """
    if not layer_ids:
        return {}
    rows = conn.execute(
        text("""
            SELECT subject_id, actor, ts FROM audit_log
            WHERE event_type = 'policy_layer.published'
              AND subject_id = ANY(:ids)
            ORDER BY audit_id
        """),
        {"ids": [str(i) for i in layer_ids]},
    ).mappings().all()
    return {int(row["subject_id"]): row for row in rows}


def has_global_baseline(
    conn: Connection, engagement_id: str, *, customer_id: str | None = None
) -> bool:
    """Is a global baseline in force for an engagement created now (5.20, D54)?

    Asked of the shared applicability fragment, not of a query of its own: it is "would the merge
    see a global ``baseline_global`` row for a live engagement of this customer", and the answer
    for an engagement whose row does not exist yet is exactly what ``create_engagement`` needs to
    know before it freezes one. A baseline scoped to another customer does not count (5.35); an
    engagement-scoped row that merely carries the name does not either.
    """
    rows = _select_applicable(
        conn, engagement_id, "id, layer, engagement_id", customer_id=customer_id)
    return any(r["layer"] == "baseline_global" and r["engagement_id"] is None for r in rows)


PUBLISHED_AFTER_FREEZE = "published_after_freeze"
RETIRED_AFTER_FREEZE = "retired_after_freeze"


@dataclass(frozen=True)
class FrozenOutLayer:
    """A global-baseline change the engagement's freeze deliberately did not follow (D54).

    ``change`` is ``published_after_freeze`` (a newer baseline: **not** in force for this
    engagement) or ``retired_after_freeze`` (a baseline row that was in force at the freeze and
    has since been retired: **still** in force for this engagement, ``still_applied``). It is a
    report -- see :func:`list_frozen_out_baseline_changes` -- and decides nothing.
    """

    id: int
    layer: str
    version: int
    customer_id: str | None
    document: Mapping[str, Any]
    change: str
    still_applied: bool

    def as_dict(self) -> dict[str, Any]:
        return {
            "id": self.id, "layer": self.layer, "version": self.version,
            "customer_id": self.customer_id, "document": _as_stored(self.document),
            "change": self.change, "still_applied": self.still_applied,
        }


def list_frozen_out_baseline_changes(
    conn: Connection, engagement_id: str
) -> tuple[FrozenOutLayer, ...]:
    """Which global-baseline changes this engagement's freeze left out (D54, report-only).

    §4.5 makes the answer to "why does this engagement not have the new deny" *by design* -- it
    froze -- and by design is the kind of answer that is invisible without SQL, which is
    DEFERRED 11.1 again. So this reports it, in the D14 spirit: **it reports, it does not
    decide.** Nothing here feeds the merge, the listing's rows or the policy version, and it
    writes nothing.

    Two kinds, both positions read from ``policy_change_seq``: a baseline **published after** the
    freeze that is still active (not applied), and a baseline **retired after** the freeze that
    was in force at it (still applied, so the engagement has not followed the retirement). A row
    published and retired after the freeze changed nothing for anyone and is not listed. An
    engagement with no recorded freeze (``baseline_frozen_through`` NULL) has nothing frozen
    out: its baseline is live, and the result is empty.

    The eligibility clause (whose rows these could be) is the merge's own, ``_ELIGIBLE``.
    """
    frozen = conn.execute(
        text(f"SELECT {_FROZEN_POINT}"), {"eid": engagement_id},
    ).scalar_one()
    if frozen is None:
        return ()
    rows = conn.execute(
        text(f"""
            SELECT id, layer, version, customer_id, document, active,
                   COALESCE(created_seq, 0) AS created_seq, deactivated_seq
            FROM policy_layers
            WHERE {_ELIGIBLE} AND {_IS_GLOBAL_BASELINE}
            ORDER BY id
        """),
        {"eid": engagement_id, "cust": None},
    ).mappings().all()
    out: list[FrozenOutLayer] = []
    for row in rows:
        newer = row["created_seq"] >= frozen
        if newer and row["active"]:
            change, applied = PUBLISHED_AFTER_FREEZE, False
        elif (not newer and not row["active"]
              and row["deactivated_seq"] is not None and row["deactivated_seq"] > frozen):
            change, applied = RETIRED_AFTER_FREEZE, True
        else:
            continue
        out.append(FrozenOutLayer(
            id=row["id"], layer=row["layer"], version=row["version"],
            customer_id=row["customer_id"], document=row["document"],
            change=change, still_applied=applied,
        ))
    return tuple(out)


def load_effective_policy(
    conn: Connection, engagement_id: str
) -> EffectivePolicy:
    """Merge the stored layers that apply to this engagement (§4.5).

    Selects the same set ``current_policy_version`` counts — active layers that
    are global or this engagement's — so the version a capability records and
    the policy it was issued under describe the same thing.
    :func:`list_effective_policy_layers` reports that same set, through the same
    predicate, so the listing and the enforcement cannot come apart.

    Every active applicable row participates; see :func:`_combine` for why rows
    sharing a layer name are folded together rather than resolved by recency.

    A layer nobody has published resolves to its neutral element, so an empty
    table yields an unconstrained policy rather than an empty one — the §4.5 bug
    that ``intersect_allow`` exists to avoid, reached from the loading side.
    """
    rows = _select_applicable(conn, engagement_id, "id, layer, document")
    return _merge_documents((row["layer"], row["document"], row["id"]) for row in rows)


def _merge_documents(documents: Iterable[tuple]) -> EffectivePolicy:
    """The one place stored documents become an :class:`EffectivePolicy`: ``(layer, document)``, or
    ``(layer, document, id)`` so that one with a fault can be named."""
    grouped: dict[str, list[PolicyLayer]] = {name: [] for name in LAYER_ORDER}
    for layer, document, *row_id in documents:
        if layer in grouped:
            if document is None:
                document = "null"  # a stored JSON null has a fault; it is not "no opinion"
            grouped[layer].append(PolicyLayer.from_document(layer, document))
            read = grouped[layer][-1]
            if read.invalid and row_id:
                grouped[layer][-1] = replace(read, invalid=tuple(
                    InvalidDocument(one.layer, row_id[0], one.problems) for one in read.invalid))

    return merge_policy(*(_combine(name, grouped[name]) for name in LAYER_ORDER))


def load_effective_policy_with(
    conn: Connection, engagement_id: str, extra: Iterable[tuple[str, Mapping[str, Any]]],
) -> EffectivePolicy:
    """What :func:`load_effective_policy` would return if these ``(layer, document)`` pairs were
    also published and active. **Reads; writes nothing.**

    For a rehearsal: a dry run that has to show the policy *after* a publication cannot infer it
    from what the document leaves out. The rows in force now are selected by the same predicate
    as the real load, the pairs are added to them, and the same merge runs -- so the answer is
    produced by the code that will produce it for real, not restated beside it. An emergency
    overlay is checked by the same tighten-only validation a publication applies (a document
    that would relax something raises, rather than yielding a policy nobody could publish). Any
    other fault of a document is in the answer's ``invalid``, as it would be of a stored one.
    """
    pairs = list(extra)
    for layer, document in pairs:
        if layer == EMERGENCY_OVERLAY:
            validate_emergency_overlay(document)
    rows = _select_applicable(conn, engagement_id, "id, layer, document")
    return _merge_documents([(row["layer"], row["document"]) for row in rows] + pairs)


__all__ = [
    "EMERGENCY_OVERLAY",
    "CUSTOMER",
    "ENGAGEMENT",
    "GLOBAL",
    "EffectiveLayer",
    "EmergencyOverlayError",
    "FrozenOutLayer",
    "PUBLISHED_AFTER_FREEZE",
    "PolicyLayerError",
    "RETIRED_AFTER_FREEZE",
    "deactivate_policy_layer",
    "has_global_baseline",
    "list_effective_policy_layers",
    "list_frozen_out_baseline_changes",
    "load_effective_policy",
    "load_effective_policy_with",
    "max_applicable_layer_id",
    "publish_policy_layer",
]
