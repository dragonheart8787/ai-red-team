"""The decision document: what a person reads and signs before anything is approved (D69-APPROVE).

``docs/D69_APPROVE_STAGE1_DESIGN.md``, sections 2 to 5. Three things are here and no fourth:

* **making it** (:func:`generate_request`): the whole text of every proposal that waits, from the
  database, the registration (``approval_registration``) and the committed files it names. Printable
  ASCII and ``\\n`` only; whatever a model wrote is one JSON string on one line, after a heading
  that says so, and every such field is there, ``none`` when there is nothing;
* **making it again** (:func:`verify_document`, :func:`verify_for_proposal`,
  :func:`verify_denial`): the text a person signed is never interpreted. It has to be, byte for
  byte, the committed request with its decision lines filled in, and the present state has to give
  the same text again;
* **checking the signature** (:func:`verify_signature`): ``ssh-keygen -Y verify``, by an absolute
  path, without a shell, with an empty environment, against the one committed file of signers.

Nothing here approves, denies or writes. Every doubt is a :class:`DocumentRefused` with one of
:data:`REASONS`. The signer's identity, the namespace, the path of the signers and the two programs
are constants; nothing a caller passes and no environment variable replaces them.
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
import secrets
import subprocess
import tempfile
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from sqlalchemy import Connection, text

from control_plane.api import approval_registration
from control_plane.api.approval_registration import LONGEST_SECONDS, ApprovalRegistration
from control_plane.api.function_api import execution_constraints
from control_plane.canonicalizer.authorization import resolve_authorization
from control_plane.canonicalizer.metadata import resolve_metadata
from control_plane.canonicalizer.target import CanonicalizationError, normalize_target
from control_plane.orchestrator import stages
from control_plane.orchestrator.dispatch import FINGERPRINT_SOURCE_ACTION, SUCCEEDED
from control_plane.scheduler.vocab import NETWORK_ACTIONS
from tool_gateway import registry
from tool_gateway.adapters import whatweb
from tool_gateway.adapters._http import AdapterError
from tool_gateway.sandbox import DEFAULT_IMAGE, DockerSandbox

REPO_ROOT = Path(__file__).resolve().parents[2]
#: The one file of who may sign, relative to the repository. A registered file: it has to be in the
#: registered commit, and the working tree's has to be the same.
ALLOWED_SIGNERS = "control_plane/api/approval_allowed_signers"
IDENTITY = "owner"
NAMESPACE = "cyberorch-approval-v1"
SSH_KEYGEN = "/usr/bin/ssh-keygen"
GIT = "/usr/bin/git"
TIMEOUT_SECONDS = 10
#: Where the private directory of a verification is made: a constant, not ``TMPDIR``.
PRIVATE_PARENT = "/tmp"  # noqa: S108 - a new directory of mode 0700 is made in it
LARGEST_DOCUMENT = 1_000_000
LARGEST_SIGNATURE = 4_096
#: The most characters of JSON one field of a model's is shown with; the rest is a sha256.
LONGEST_FIELD = 4_000

APPROVE, DENY, UNDECIDED = "APPROVE", "DENY", "UNDECIDED"
DECISIONS = (APPROVE, DENY, UNDECIDED)
FORM = "cyberorch approval decision, form 1"
END = "=== end\n"
_OPEN = f"decision: {UNDECIDED}"
_HEAD = re.compile(r"=== proposal ([0-9]+) of ([0-9]+): ([!-~]+)")
_TIME = "%Y-%m-%dT%H:%M:%SZ"

# -- why a document is refused: a closed list ------------------------------------------------------
NOT_REGISTERED = "approval_not_registered"
SIGNERS_REFUSED = "allowed_signers_refused"
SIGNATURE_REQUIRED = "signature_required"
SIGNATURE_INVALID = "signature_invalid"
DOCUMENT_EXPIRED = "document_expired"
DOCUMENT_FROM_LATER = "document_from_later"
DOCUMENT_ALREADY_USED = "document_already_used"
DOCUMENT_DIFFERS = "document_differs"
NOT_COMMITTED = "not_committed"
REQUEST_BEFORE_REGISTRATION = "request_before_registration"
NOTHING_WAITS = "nothing_waits"
PROPOSAL_NOT_FOUND = "proposal_not_found"
PROPOSAL_NOT_IN_DOCUMENT = "proposal_not_in_document"
NOT_APPROVED_IN_DOCUMENT = "decision_is_not_approve"
NOT_DENIED_IN_DOCUMENT = "decision_is_not_deny"
REASONS_DIFFER = "reasons_differ_from_content"
OPINION_MISSING = "reviewer_opinion_missing"
AUTHORIZATION_GONE = "authorization_gone"
TARGET_NOT_CANONICALIZABLE = "target_not_canonicalizable"
VALUE_NOT_PRINTABLE = "value_not_printable"
EXECUTION_VALUES_MISSING = "execution_values_missing"
EXECUTION_VALUES_CHANGED = "execution_values_changed"
SOURCE_EVIDENCE_REFUSED = "source_evidence_refused"
REASONS = (
    NOT_REGISTERED, SIGNERS_REFUSED, SIGNATURE_REQUIRED, SIGNATURE_INVALID, DOCUMENT_EXPIRED,
    DOCUMENT_FROM_LATER, DOCUMENT_ALREADY_USED, DOCUMENT_DIFFERS, NOT_COMMITTED,
    REQUEST_BEFORE_REGISTRATION,
    NOTHING_WAITS, PROPOSAL_NOT_FOUND, PROPOSAL_NOT_IN_DOCUMENT, NOT_APPROVED_IN_DOCUMENT,
    NOT_DENIED_IN_DOCUMENT,
    REASONS_DIFFER, OPINION_MISSING, AUTHORIZATION_GONE, TARGET_NOT_CANONICALIZABLE,
    VALUE_NOT_PRINTABLE, EXECUTION_VALUES_MISSING, EXECUTION_VALUES_CHANGED,
    SOURCE_EVIDENCE_REFUSED,
)

#: The audit event that says a document has been carried out: nothing accepts it again.
USED_EVENT = "approval_document.used"


class DocumentRefused(RuntimeError):
    """The document cannot be made, or is not accepted. ``code`` is one of :data:`REASONS`."""

    def __init__(self, code: str, detail: str = "") -> None:
        assert code in REASONS, code
        super().__init__(f"{code}: {detail}" if detail else code)
        self.code = code


@dataclass(frozen=True)
class Verified:
    """A document that was signed by the owner and is still what the present state gives."""

    text: str
    signature: str
    sha256: str
    one_time_code: str
    not_valid_after: datetime
    signer: str
    decisions: Mapping[str, str]


def _now() -> datetime:
    return datetime.now(UTC)


# -- the registration and the committed files ------------------------------------------------------

def registration_of(engagement_id: str) -> ApprovalRegistration:
    found = approval_registration.REGISTERED.get(engagement_id)
    if not isinstance(found, ApprovalRegistration):
        raise DocumentRefused(NOT_REGISTERED, "this engagement has no registration for approvals")
    if not isinstance(found.commit, str) or not re.fullmatch(r"[0-9a-f]{40}", found.commit):
        raise DocumentRefused(NOT_REGISTERED, "the registered commit is not a whole commit id")
    seconds = found.valid_for_seconds
    if type(seconds) is not int or not 0 < seconds <= LONGEST_SECONDS:
        raise DocumentRefused(NOT_REGISTERED, "the registered time limit is not one it may be")
    return found


def _git(*args: str) -> bytes:
    """What git answers, or a refusal. The repository's files as committed, never the tree's."""
    try:
        done = subprocess.run(  # noqa: S603 - a constant program, no shell
            [GIT, "--no-replace-objects", "-C", str(REPO_ROOT), *args], env={},
            stdin=subprocess.DEVNULL, capture_output=True, timeout=TIMEOUT_SECONDS, check=True)
    except Exception as exc:
        raise DocumentRefused(NOT_COMMITTED, f"git {args[0]} did not answer") from exc
    return done.stdout


def _committed(path: str, revision: str = "HEAD") -> bytes:
    return _git("cat-file", "blob", f"{revision}:{path}")


def _committed_request(registration: ApprovalRegistration) -> str:
    """The request as committed, after the registered commit and not in it."""
    _git("merge-base", "--is-ancestor", registration.commit, "HEAD")
    if _git("ls-tree", registration.commit, "--", registration.request):
        raise DocumentRefused(REQUEST_BEFORE_REGISTRATION, registration.request)
    return _ascii(_committed(registration.request))


def _signers(registration: ApprovalRegistration) -> tuple[bytes, str]:
    """The registered file of signers and the key's fingerprint. Exactly one line of exactly one
    form; missing, empty, longer or otherwise written, and nobody can sign anything."""
    try:
        content = _committed(ALLOWED_SIGNERS, registration.commit)
        here = (REPO_ROOT / ALLOWED_SIGNERS).read_bytes()
    except (DocumentRefused, OSError) as exc:
        raise DocumentRefused(SIGNERS_REFUSED, "the file is not there, or not registered") from exc
    if here != content or _committed(ALLOWED_SIGNERS) != content:
        raise DocumentRefused(SIGNERS_REFUSED, "the file is not the registered one")
    line = re.fullmatch(
        rb'owner namespaces="cyberorch-approval-v1" ssh-ed25519 ([A-Za-z0-9+/]{68})\n', content)
    key = base64.b64decode(line[1]) if line else b""
    if not key.startswith(b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20"):
        raise DocumentRefused(SIGNERS_REFUSED, "the file is not one line of the registered form")
    digest = base64.b64encode(hashlib.sha256(key).digest()).decode().rstrip("=")
    return content, f"SHA256:{digest}"


def verify_signature(document: bytes, signature: bytes, signers: bytes) -> None:
    """``ssh-keygen -Y verify`` over exactly these bytes; anything but its exit code 0 is a refusal.
    The three files are in a new directory only this user can read, gone afterwards."""
    try:
        if not 0 < len(document) <= LARGEST_DOCUMENT or not 0 < len(signature) <= LARGEST_SIGNATURE:
            raise ValueError("a document or a signature of a size it may not have")
        with tempfile.TemporaryDirectory(prefix="cyberorch-approval-", dir=PRIVATE_PARENT) as name:
            directory = Path(name)
            for file, content in (("signers", signers), ("signature", signature)):
                with open(directory / file, "xb") as handle:
                    handle.write(content)
            done = subprocess.run(  # noqa: S603 - a constant program, no shell
                [SSH_KEYGEN, "-Y", "verify", "-f", str(directory / "signers"), "-I", IDENTITY,
                 "-n", NAMESPACE, "-s", str(directory / "signature")],
                input=document, env={}, cwd=directory, stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL, timeout=TIMEOUT_SECONDS, check=False)
        if done.returncode != 0:
            raise ValueError(f"ssh-keygen ended with {done.returncode}")
    except Exception as exc:
        raise DocumentRefused(SIGNATURE_INVALID, f"{type(exc).__name__}") from exc


# -- text ------------------------------------------------------------------------------------------

def _ascii(data: bytes) -> str:
    """The bytes as text, when they are printable ASCII and newlines; a carriage return is not."""
    if re.search(rb"[^\n\x20-\x7e]", data):
        raise DocumentRefused(DOCUMENT_DIFFERS, "a byte that a document cannot have")
    return data.decode("ascii")


def _plain(value: object) -> str:
    """A fact, on its line as it is. One that would not be one printable line is refused."""
    shown = str(value)
    if not re.fullmatch(r"[\x20-\x7e]+", shown):
        raise DocumentRefused(VALUE_NOT_PRINTABLE, json.dumps(shown)[:200])
    return shown


def _json(value: object) -> str:
    return json.dumps(value, ensure_ascii=True, sort_keys=True)


def _shown(name: str, value: object) -> str:
    """One field a model wrote, on one line: ``none``, a yes or no, a number, or its JSON, with how
    much of it there is. More than :data:`LONGEST_FIELD` is cut, and the sha256 of all is given."""
    if value is None or value == "" or (isinstance(value, (list, tuple, dict)) and not value):
        return f"{name}: none"
    if isinstance(value, bool):
        return f"{name}: {'yes' if value else 'no'}"
    count, unit = (len(value), "character" if isinstance(value, str) else "value") \
        if isinstance(value, (str, list, tuple, dict)) else (1, "value")
    size = f"{count} {unit}{'' if count == 1 else 's'}"
    whole = _json(value)
    if len(whole) > LONGEST_FIELD:
        sha = hashlib.sha256(whole.encode()).hexdigest()
        return (f"{name} ({size}, CUT: the first {LONGEST_FIELD} of {len(whole)} characters of "
                f"JSON, sha256 of all {sha}): {_json(whole[:LONGEST_FIELD])}")
    return f"{name} ({size}): {whole}"


# -- one proposal ----------------------------------------------------------------------------------

_ROW_SQL = """
    SELECT proposal_id, action, target, "authorization", discovery, resources, expected_data,
           writes_data, changes_state, reason, decision, decision_reasons, reviewer_hints,
           pipeline_stage
    FROM action_proposals WHERE {which}
    ORDER BY created_at ASC, proposal_id COLLATE "C" ASC
"""
#: Keys of the stored target that have a line of their own, or say what the target is. Any other is
#: shown as a model's.
_OWN_LINE = frozenset({"logical_identity", "normalized", "address_count", "port", "path", "ports",
                       "scan_type"})


def _waiting(conn: Connection) -> list[dict[str, Any]]:
    """Every proposal of the connection's engagement that waits for a person, oldest first."""
    return [dict(row) for row in conn.execute(
        text(_ROW_SQL.format(which="pipeline_stage = :waits")),
        {"waits": stages.AWAITING_APPROVAL}).mappings()]


def _rows(conn: Connection, proposal_ids: Sequence[str]) -> list[dict[str, Any]]:
    return [dict(row) for row in conn.execute(
        text(_ROW_SQL.format(which="proposal_id = ANY(:ids)")),
        {"ids": list(proposal_ids)}).mappings()]


def _opinion(conn: Connection, row: Mapping[str, Any]) -> dict[str, Any]:
    """All the Reviewer said, from the audited decision; what the proposal keeps has to agree."""
    found = conn.execute(
        text("SELECT payload -> 'reviewer_opinion' FROM audit_log WHERE subject_id = :p "
             "AND subject_type = 'action_proposal' AND event_type = 'policy.decided'"),
        {"p": row["proposal_id"]}).scalars().all()
    opinion = found[0] if len(found) == 1 and isinstance(found[0], Mapping) else {}
    lists = ("possible_sensitive_data_hint", "semantic_risk_hints")
    if (not {"risk_hint", "recommended_escalation", *lists} <= set(opinion)
            or not isinstance(opinion["recommended_escalation"], bool)
            or not all(isinstance(opinion[name], list) for name in lists)):
        raise DocumentRefused(OPINION_MISSING, row["proposal_id"])
    kept = row["reviewer_hints"] or {}
    if any(kept.get(name) != opinion[name] for name in ("risk_hint", lists[0])):
        raise DocumentRefused(OPINION_MISSING, f"{row['proposal_id']}: two different opinions")
    return dict(opinion)


def _check_reasons(row: Mapping[str, Any], opinion: Mapping[str, Any], metadata: Any) -> None:
    """Each reason a person is asked for has to be visible in what the document shows, and what is
    shown has to have its reason. A reason this function does not know is refused."""
    reasons = set(row["decision_reasons"] or ())
    fit = (row["reviewer_hints"] or {}).get("plan_fit")
    fit = fit if isinstance(fit, Mapping) else {}
    goal, cause = fit.get("goal_fit"), fit.get("goal_fit_cause")
    quiet = goal in (None, "plausible") or (goal == "not_assessed" and cause in (
        "disabled", "not_applicable", "class_not_enabled", "class_suspended"))
    lower = {name for seen in metadata.observations for name in seen.data_class}
    always = {   # the policy asks for these whenever they hold
        "sensitive_data_hint": bool(opinion["possible_sensitive_data_hint"]),
        "high_risk": opinion["risk_hint"] == "high",
        "untrusted_discovery_source":
            (row["discovery"] or {}).get("introduced_by_untrusted") is True,
    }
    seen = {     # and for these only by its switches or for some actions
        "unknown_classification_for_action_class": not metadata.known,
        "non_authoritative_sensitivity": bool(lower - set(metadata.data_class)),
        "proposal_without_task": fit.get("task_relation") == "no_task",
        "proposal_outside_task":
            bool(fit) and fit.get("task_relation") not in ("matches_task", "no_task"),
        "plan_implausible": goal == "implausible",
        "plan_unverified": goal == "insufficient_context",
        "plan_check_failed": not quiet and goal not in ("implausible", "insufficient_context"),
        **always,
    }
    wrong = sorted({name for name in reasons if not seen.get(name, False)}
                   | {name for name, holds in always.items() if holds and name not in reasons})
    if wrong or not reasons:
        raise DocumentRefused(REASONS_DIFFER, f"{row['proposal_id']}: {', '.join(wrong) or 'none'}")


def _image_ref(action: str) -> str:
    return getattr(registry.adapter_for(action), "IMAGE", None) or DEFAULT_IMAGE


def local_image_id(reference: str) -> str:
    """The id of the image this machine has under that name."""
    return DockerSandbox().client().images.get(reference).id


def registered_image(action: str, registration: ApprovalRegistration) -> str:
    """The registered id of the action's image, which is the one this machine has by its name."""
    registered = registration.images.get(action)
    if not isinstance(registered, str) or not re.fullmatch(r"sha256:[0-9a-f]{64}", registered):
        raise DocumentRefused(EXECUTION_VALUES_MISSING, f"no registered image for {action}")
    try:
        here = local_image_id(_image_ref(action))
    except Exception as exc:
        raise DocumentRefused(EXECUTION_VALUES_CHANGED,
                              f"the image of {action} cannot be read") from exc
    if here != registered:
        raise DocumentRefused(EXECUTION_VALUES_CHANGED, f"the image of {action} is another")
    return registered


def execution_values(row: Mapping[str, Any], registration: ApprovalRegistration) -> dict[str, Any]:
    """The values the action runs with: the registration's, never the proposal's or a caller's. The
    document shows them, the approval keeps them, and the dispatch asks for them again."""
    action = row["action"]
    values: dict[str, Any] = {"image": registered_image(action, registration)}

    def needed(*names: str) -> None:
        for name in names:
            value = getattr(registration, name)
            if not value:
                raise DocumentRefused(EXECUTION_VALUES_MISSING, f"{action}: {name}")
            values[name] = list(value) if isinstance(value, tuple) else value

    if action == "dns.resolve":
        needed("dns_server", "dns_network_allowlist")
        if row["target"].get("dns_server") != registration.dns_server:
            raise DocumentRefused(EXECUTION_VALUES_CHANGED, "the proposal has another nameserver")
    if action == FINGERPRINT_SOURCE_ACTION:
        needed("web_tool_network", "web_target_network")
    return values


def _runs_with(row: Mapping[str, Any], registration: ApprovalRegistration | None) -> str:
    """The same values as a person reads them."""
    if registration is None:
        return "NOT REGISTERED: this proposal cannot be approved"
    action, values = row["action"], execution_values(row, registration)
    image = f"image {values['image']}"
    if action == "dns.resolve":
        return _plain(f"nameserver {values['dns_server']}; network "
                      f"{', '.join(values['dns_network_allowlist'])}; {image}")
    if action == FINGERPRINT_SOURCE_ACTION:
        return _plain(f"tool network {values['web_tool_network']}; target network "
                      f"{values['web_target_network']}; {image}")
    if action == whatweb.ACTION:
        return f"no network; {image}"
    if action in NETWORK_ACTIONS:
        return f"network: the scope object's own block, derived when it runs; {image}"
    return f"network: AS THE CALLER GIVES IT WHEN IT RUNS, NOT REGISTERED; {image}"


_NEWER_SQL = """
    SELECT count(*) FROM evidence e
    JOIN tool_runs r ON r.run_id = e.run_id AND r.engagement_id = e.engagement_id
    JOIN capabilities c ON c.capability_id = r.capability_id
    WHERE c.action = :action AND r.status = :succeeded AND r.normalized_params ->> 'url' = :url
      AND e.raw_collected_at > :read AND e.raw_collected_at < :written
"""


def execution_record(conn: Connection, row: Mapping[str, Any],
                     registration: ApprovalRegistration) -> dict[str, Any]:
    """:func:`execution_values`, and the evidence the action reads with its sha256: what an
    approval keeps, as JSON gives it back."""
    values = execution_values(row, registration)
    if row["action"] == whatweb.ACTION:
        found, _ = _source(conn, row, normalize_target(dict(row["target"])))
        values["source_evidence_id"] = found["evidence_id"]
        values["source_raw_sha256"] = found["raw_sha256"]
    return values


def _source(conn: Connection, row: Mapping[str, Any], target: Any) -> tuple[Mapping[str, Any], str]:
    """The web.get evidence an ``http.fingerprint`` names, and the URL both are of."""
    try:
        url = whatweb.target_url(row["target"], target.logical_identity.value)
    except AdapterError as exc:
        raise DocumentRefused(SOURCE_EVIDENCE_REFUSED, str(exc)[:200]) from exc
    found = conn.execute(
        text("SELECT e.evidence_id, e.raw_sha256, e.raw_collected_at FROM evidence e "
             "JOIN tool_runs r ON r.run_id = e.run_id AND r.engagement_id = e.engagement_id "
             "JOIN capabilities c ON c.capability_id = r.capability_id "
             "WHERE e.evidence_id = :e AND c.action = :action AND r.status = :succeeded "
             "AND r.normalized_params ->> 'url' = :url"),
        {"e": row["target"].get("source_evidence_id"), "action": FINGERPRINT_SOURCE_ACTION,
         "succeeded": SUCCEEDED, "url": url},
    ).mappings().one_or_none()
    if found is None:
        raise DocumentRefused(SOURCE_EVIDENCE_REFUSED, "no web.get of the same URL has that id")
    return found, url


def _reads(conn: Connection, row: Mapping[str, Any], target: Any,
           written_at: datetime) -> tuple[str, str]:
    """The two lines about the evidence the action reads: which, and whether it was the newest."""
    if row["action"] != whatweb.ACTION:
        return "reads: none", "a newer fetch of the same target before this was written: no"
    found, url = _source(conn, row, target)
    newer = conn.execute(text(_NEWER_SQL), {
        "action": FINGERPRINT_SOURCE_ACTION, "succeeded": SUCCEEDED, "url": url,
        "read": found["raw_collected_at"], "written": written_at}).scalar_one()
    return (_plain(f"reads: evidence {found['evidence_id']}; raw sha256 {found['raw_sha256']}; "
                   f"fetched {found['raw_collected_at'].astimezone(UTC).strftime(_TIME)}"),
            f"a newer fetch of the same target before this was written: {'yes' if newer else 'no'}")


def _defaults(row: Mapping[str, Any], host: str) -> str:
    """What the action runs with where the proposal gives no value."""
    if row["action"] != "network.scan":
        return "the tool's own default"
    used = execution_constraints({}, host)
    missing = {name: used[name] for name in ("ports", "scan_type") if name not in row["target"]}
    return _json(missing) if missing else "none is missing"


def _effect(row: Mapping[str, Any]) -> str:
    """What two proposals share when they would run the same thing."""
    target = normalize_target(dict(row["target"]))
    return _json([row["action"], target.normalized,
                  execution_constraints(dict(row["target"]), target.logical_identity.value)])


def _same_as(rows: Sequence[Mapping[str, Any]], index: int) -> str:
    def effect(row: Mapping[str, Any]) -> str | None:
        try:
            return _effect(row)
        except CanonicalizationError:
            return None

    mine = effect(rows[index])
    same = [str(at + 1) for at, row in enumerate(rows) if at != index and effect(row) == mine]
    return f"yes, proposal {', '.join(same)}" if mine is not None and same else "no"


def _classification(metadata: Any) -> str:
    if not metadata.known:
        return "unknown"
    return _plain(
        f"{metadata.authority}; {metadata.classification_source}; version "
        f"{metadata.classification_version}; asset {metadata.asset_id}; resource class "
        f"{', '.join(metadata.resource_class) or 'none'}; data class "
        f"{', '.join(metadata.data_class) or 'none'}")


def _block(conn: Connection, rows: Sequence[Mapping[str, Any]], index: int, *,
           registration: ApprovalRegistration | None, written_at: datetime) -> str:
    """The text of one proposal, from the present state; its decision line is open."""
    row = rows[index]
    stored = dict(row["target"])
    try:
        target = normalize_target(stored)
    except CanonicalizationError as exc:
        raise DocumentRefused(TARGET_NOT_CANONICALIZABLE, row["proposal_id"]) from exc
    resolution = resolve_authorization(
        conn, target=target, action=row["action"], authorization=dict(row["authorization"]))
    if not resolution.authorized:
        raise DocumentRefused(AUTHORIZATION_GONE,
                              f"{row['proposal_id']}: {', '.join(resolution.reasons)}")
    metadata = resolve_metadata(conn, target=target)
    opinion = _opinion(conn, row)
    _check_reasons(row, opinion, metadata)
    hints = row["reviewer_hints"] or {}
    introduced = (row["discovery"] or {}).get("introduced_by_untrusted")
    source, newer = _reads(conn, row, target, written_at)
    shown = _OWN_LINE | ({"source_evidence_id"} if row["action"] == whatweb.ACTION else
                         {"dns_server"} if row["action"] == "dns.resolve" and registration
                         else set())
    identity = target.logical_identity
    lines = [
        _plain(f"=== proposal {index + 1} of {len(rows)}: {row['proposal_id']}"),
        "--- facts of the system",
        _plain(f"action: {row['action']}"),
        _plain(f"target: {identity.type} {identity.value}"),
        f"port: {target.port or 'none'}",
        _plain(f"scope object: {resolution.scope_object_id}"),
        f"classification: {_classification(metadata)}",
        _shown("lower classifications", [seen.as_dict() for seen in metadata.observations]),
        _plain(f"why a person is asked: {', '.join(sorted(row['decision_reasons'] or ()))}"),
        "introduced by untrusted text: "
        + {True: "yes", False: "no"}.get(introduced, "not recorded"),
        _shown("fit to its task", hints.get("plan_fit")),
        f"same as another proposal here: {_same_as(rows, index)}",
        f"runs with: {_runs_with(row, registration)}",
        f"used where no value is given: {_defaults(row, identity.value)}",
        source,
        newer,
        "--- WRITTEN BY A MODEL, NOT TO BE TRUSTED",
        _shown("path", stored.get("path")),
        _shown("ports", stored.get("ports")),
        _shown("scan type", stored.get("scan_type")),
        _shown("other parameters",
               {key: value for key, value in stored.items()
                if value is not None and key not in shown}),
        _shown("reason for it", row["reason"]),
        _shown("expected data", list(row["expected_data"] or ())),
        _shown("resources", list(row["resources"] or ())),
        _shown("writes data", row["writes_data"]),
        _shown("changes state", row["changes_state"]),
        _shown("reviewer, risk", opinion["risk_hint"]),
        _shown("reviewer, sensitive data", opinion["possible_sensitive_data_hint"]),
        _shown("reviewer, observations", opinion["semantic_risk_hints"]),
        _shown("reviewer, recommends asking a person", opinion["recommended_escalation"]),
    ]
    body = "\n".join(lines) + "\n"
    return (f"{body}content sha256: {hashlib.sha256(body.encode()).hexdigest()}\n{_OPEN}\n\n")


def show(conn: Connection, *, engagement_id: str, proposal_id: str | None = None) -> str:
    """The text the document would have for one proposal that waits, or for all, by the same
    function and without a decision line. For an engagement that is not registered it says so on the
    line of what it would run with. Read only."""
    rows = _waiting(conn)
    chosen = [at for at, row in enumerate(rows) if proposal_id in (None, row["proposal_id"])]
    if not chosen:
        raise DocumentRefused(PROPOSAL_NOT_FOUND if proposal_id else NOTHING_WAITS, engagement_id)
    registration = (registration_of(engagement_id)
                    if engagement_id in approval_registration.REGISTERED else None)
    now = _now()
    return "\n".join(_block(conn, rows, at, registration=registration, written_at=now)
                     .removesuffix(f"{_OPEN}\n\n") for at in chosen)


# -- the whole document ----------------------------------------------------------------------------

def _header(engagement_id: str, registration: ApprovalRegistration, *, written_at: datetime,
            code: str, count: int) -> str:
    until = written_at + timedelta(seconds=registration.valid_for_seconds)
    files = [f"{name}: {path} sha256 {hashlib.sha256(_committed(path)).hexdigest()}"
             for name, path in (("first record", registration.first_record),
                                ("state after the first part", registration.state))]
    return "\n".join((
        FORM, _plain(f"engagement: {engagement_id}"), f"registered commit: {registration.commit}",
        *map(_plain, files), f"written at: {written_at.strftime(_TIME)}",
        f"not valid after: {until.strftime(_TIME)}", f"one-time code: {code}",
        f"proposals: {count}")) + "\n\n"


def _whole(conn: Connection, engagement_id: str, registration: ApprovalRegistration, *,
           written_at: datetime, code: str) -> str:
    rows = _waiting(conn)
    if not rows:
        raise DocumentRefused(NOTHING_WAITS, engagement_id)
    return (_header(engagement_id, registration, written_at=written_at, code=code, count=len(rows))
            + "".join(_block(conn, rows, index, registration=registration, written_at=written_at)
                      for index in range(len(rows)))
            + END)


def generate_request(conn: Connection, *, engagement_id: str) -> str:
    """The document to be committed as the request: every decision open. It writes nothing."""
    return _whole(conn, engagement_id, registration_of(engagement_id),
                  written_at=_now().replace(microsecond=0), code=secrets.token_hex(16))


def fill_in(request: str, decisions: Sequence[str]) -> str:
    """The request with its decision lines, in order: what the owner's three pasted lines make of
    the committed file. A wrong number of them, or any other line, is a refusal."""
    lines, given = request.split("\n"), list(decisions)
    places = [at for at, line in enumerate(lines) if line == _OPEN]
    if len(places) != len(given) or any(line not in [f"decision: {word}" for word in DECISIONS]
                                        for line in given):
        raise DocumentRefused(DOCUMENT_DIFFERS, "the decision lines do not fit the request")
    for at, line in zip(places, given, strict=True):
        lines[at] = line
    return "\n".join(lines)


def _decisions(document: str, request: str) -> dict[str, str]:
    """Each proposal's decision. Everything but those lines has to be the committed request's."""
    ours, theirs = request.split("\n"), document.split("\n")
    decisions: dict[str, str] = {}
    proposal = None
    if len(ours) != len(theirs):
        raise DocumentRefused(DOCUMENT_DIFFERS, "not the committed request with its decisions")
    for mine, given in zip(ours, theirs, strict=True):
        head = _HEAD.fullmatch(mine)
        if head:
            proposal = head[3]
        if mine != _OPEN:
            if given != mine:
                raise DocumentRefused(DOCUMENT_DIFFERS, "a line that is not a decision differs")
            continue
        word = given.removeprefix("decision: ")
        if given != f"decision: {word}" or word not in DECISIONS:
            raise DocumentRefused(DOCUMENT_DIFFERS, "a decision that is none of the three")
        if proposal is None or proposal in decisions:
            raise DocumentRefused(DOCUMENT_DIFFERS, "a decision that is of no one proposal")
        decisions[proposal] = word
    return decisions


def _own_words(request: str) -> tuple[datetime, str]:
    """The two values of the header that are taken from the committed request and not made again."""
    lines = request.split("\n")
    try:
        written = lines[5].removeprefix("written at: ")
        code = lines[7].removeprefix("one-time code: ")
        moment = datetime.strptime(written, _TIME).replace(tzinfo=UTC)
        if not re.fullmatch(r"[0-9a-f]{32}", code) or moment.strftime(_TIME) != written:
            raise ValueError
    except (IndexError, ValueError) as exc:
        raise DocumentRefused(DOCUMENT_DIFFERS, "the request's header cannot be read") from exc
    return moment, code


def _check_unused(conn: Connection, sha256: str, code: str, *, begun: bool) -> None:
    """An engagement has one document, carried out once. Refused: when another one approved anything
    here, and when one has been carried out. A document that has ``begun`` may have approved others
    of its own proposals; one that has not may have approved nothing."""
    own = "AND (snapshot #>> '{document,sha256}') IS DISTINCT FROM :sha" if begun else ""
    approved = conn.execute(
        text(f"SELECT 1 FROM approvals WHERE snapshot -> 'document' IS NOT NULL {own} LIMIT 1"),
        {"sha": sha256} if begun else {}).first()
    used = conn.execute(
        text("SELECT 1 FROM audit_log WHERE event_type = :used LIMIT 1"),
        {"used": USED_EVENT}).first()
    if approved or used:
        raise DocumentRefused(DOCUMENT_ALREADY_USED, f"one-time code {code}")


def _signed(conn: Connection, engagement_id: str, document: bytes, signature: bytes, *,
            begun: bool | None) -> tuple[Verified, ApprovalRegistration, str, datetime]:
    """What every check begins with: the signature first, then the committed request, the time and
    whether it was used (``begun`` is None when what it approved is being run: it was)."""
    registration = registration_of(engagement_id)
    if document is None or signature is None:
        raise DocumentRefused(SIGNATURE_REQUIRED, "an approval is what a signed document says")
    if not isinstance(document, bytes) or not isinstance(signature, bytes):
        raise DocumentRefused(SIGNATURE_INVALID, "a document and a signature are bytes")
    signers, fingerprint = _signers(registration)
    verify_signature(document, signature, signers)
    if re.search(rb"[^\r\n\x20-\x7e]", signature):
        raise DocumentRefused(SIGNATURE_INVALID, "a byte that a signature cannot have")
    whole = _ascii(document)
    request = _committed_request(registration)
    decisions = _decisions(whole, request)
    written_at, code = _own_words(request)
    until = written_at + timedelta(seconds=registration.valid_for_seconds)
    now = _now()
    if now < written_at:
        raise DocumentRefused(DOCUMENT_FROM_LATER, "it was written later than now")
    if now >= until:
        raise DocumentRefused(DOCUMENT_EXPIRED, f"not valid after {until.strftime(_TIME)}")
    sha256 = hashlib.sha256(document).hexdigest()
    if begun is not None:
        _check_unused(conn, sha256, code, begun=begun)
    return (Verified(text=whole, signature=signature.decode("ascii"), sha256=sha256,
                     one_time_code=code, not_valid_after=until, signer=fingerprint,
                     decisions=decisions), registration, request, written_at)


def verify_document(conn: Connection, *, engagement_id: str, document: bytes,
                    signature: bytes) -> Verified:
    """The whole document, before the first of its decisions is carried out: signed, in time, not
    used, and byte for byte what the present state gives."""
    verified, registration, request, written_at = _signed(
        conn, engagement_id, document, signature, begun=False)
    if _whole(conn, engagement_id, registration, written_at=written_at,
              code=verified.one_time_code) != request:
        raise DocumentRefused(DOCUMENT_DIFFERS, "the present state gives another document")
    return verified


def verify_for_proposal(conn: Connection, *, engagement_id: str, proposal_id: str, document: bytes,
                        signature: bytes) -> Verified:
    """The document as the approval of this one proposal: all of :func:`verify_document`'s checks of
    the file, the decision ``APPROVE`` for it, and its block and the header made again. The others
    may have been decided meanwhile; none may have come."""
    return _for_proposal(conn, engagement_id, proposal_id, document, signature, approved=False)


def committed_request_of(registration: ApprovalRegistration) -> tuple[str, datetime]:
    """The committed request, after the registered commit, and the moment it is no longer good."""
    request = _committed_request(registration)
    written_at, _code = _own_words(request)
    return request, written_at + timedelta(seconds=registration.valid_for_seconds)


def verify_denial(conn: Connection, *, engagement_id: str, proposal_id: str, document: bytes,
                  signature: bytes) -> Verified:
    """The document as the denial of this one proposal: the same checks, and ``DENY`` for it."""
    verified, registration, request, written_at = _signed(
        conn, engagement_id, document, signature, begun=True)
    if verified.decisions.get(proposal_id) != DENY:
        raise DocumentRefused(NOT_DENIED_IN_DOCUMENT, proposal_id)
    _check_block(conn, engagement_id=engagement_id, proposal_id=proposal_id, request=request,
                 decisions=verified.decisions, registration=registration, written_at=written_at,
                 code=verified.one_time_code)
    return verified


def verify_begun(conn: Connection, *, engagement_id: str, document: bytes,
                 signature: bytes) -> Verified:
    """The document some of whose decisions may have been carried out, and which was not finished:
    signed, in time, the committed request's, and no other one's approvals are here. What each of
    its proposals still is, is asked where it is dispatched (:func:`verify_approved`)."""
    return _signed(conn, engagement_id, document, signature, begun=True)[0]


def verify_approved(conn: Connection, *, engagement_id: str, proposal_id: str, document: bytes,
                    signature: bytes) -> Verified:
    """The same when the proposal is about to run: the document has been used, by this proposal's
    approval, and what has come since is nothing to it."""
    return _for_proposal(conn, engagement_id, proposal_id, document, signature, approved=True)


def _for_proposal(conn: Connection, engagement_id: str, proposal_id: str, document: bytes,
                  signature: bytes, *, approved: bool) -> Verified:
    verified, registration, request, written_at = _signed(
        conn, engagement_id, document, signature, begun=None if approved else True)
    decision = verified.decisions.get(proposal_id)
    if decision is None:
        raise DocumentRefused(PROPOSAL_NOT_IN_DOCUMENT, proposal_id)
    if decision != APPROVE:
        raise DocumentRefused(NOT_APPROVED_IN_DOCUMENT, f"{proposal_id}: {decision}")
    _check_block(conn, engagement_id=engagement_id, proposal_id=proposal_id, request=request,
                decisions=verified.decisions, registration=registration, written_at=written_at,
                code=verified.one_time_code)
    if not approved and {row["proposal_id"] for row in _waiting(conn)} - set(verified.decisions):
        raise DocumentRefused(DOCUMENT_DIFFERS, "a proposal waits that the document does not have")
    return verified


def _check_block(conn: Connection, *, engagement_id: str, proposal_id: str, request: str,
                decisions: Mapping[str, str], registration: ApprovalRegistration,
                written_at: datetime, code: str) -> None:
    """The header and the proposal's own block, from the present state, at their place in the
    request."""
    rows = _rows(conn, list(decisions))
    ids = [row["proposal_id"] for row in rows]
    if ids != list(decisions):
        raise DocumentRefused(DOCUMENT_DIFFERS, "the document's proposals are not these")
    header = _header(engagement_id, registration, written_at=written_at, code=code,
                     count=len(rows))
    block = _block(conn, rows, ids.index(proposal_id), registration=registration,
                   written_at=written_at)
    if not request.startswith(header) or not request.endswith(END):
        raise DocumentRefused(DOCUMENT_DIFFERS, "the present state gives another header")
    parts = request.removeprefix(header).removesuffix(END).split(f"{_OPEN}\n\n")
    if len(parts) != len(rows) + 1 or parts[ids.index(proposal_id)] + f"{_OPEN}\n\n" != block:
        raise DocumentRefused(DOCUMENT_DIFFERS, f"the present state gives {proposal_id} otherwise")
