"""Signing in a test (D69-APPROVE, plan item 299).

A :class:`Desk` is what a registration and an owner's machine are to the product: a git repository
of its own in the test's directory, with the signers' file and the committed request, and a key made
for the test session and thrown away with it. It puts its repository and its registration in the
place of the program's constants **in this process, with monkeypatch**; the program has no argument
and no environment variable that could (``test_approval_document.py`` S2). No key is ever written
into this repository.
"""

from __future__ import annotations

import atexit
import dataclasses
import functools
import hashlib
import itertools
import shutil
import subprocess
import tempfile
import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path

import pytest
from sqlalchemy import text

from agents.base_agent import ProposedAction, ReviewerOpinion
from control_plane.api import approval_document as doc
from control_plane.api import approval_registration
from control_plane.api.approval_registration import ApprovalRegistration
from control_plane.api.approvals import ApprovalOutcome, grant_approval
from control_plane.api.function_api import propose_action
from control_plane.policy.merge import ALLOW, PolicyLayer, merge_policy
from control_plane.state.db import engagement_scope
from tests.helpers import committing_scope
from tests.task_support import attach_task
from tool_gateway.sandbox import DockerSandbox

ACTIONS = ("network.scan", "network.recon", "dns.resolve", "web.get", "http.fingerprint")
DNS_SERVER, DNS_NET = "10.92.0.3", "10.92.0.0/29"
TOOL_NET, TARGET_NET = "10.94.0.0/29", "10.82.0.0/24"
RANGE, HOST, NAME = "10.82.0.0/24", "10.82.0.10", "inventory.lab.cyberorch.test"
RECORD, STATE, REQUEST = "records/obs1a.jsonl", "rows/obs1a.json", "decisions/obs1.request"


@functools.cache
def image_id(reference: str) -> str:
    """The id of the image this machine has by that name, which is what an approved proposal is run
    with; without one, an id made of the name."""
    try:
        return DockerSandbox().client().images.get(reference).id
    except Exception:  # noqa: BLE001 - no image or no Docker: nothing will be started with it
        return "sha256:" + hashlib.sha256(reference.encode()).hexdigest()


_KEYS: dict[str, Path] = {}


def key(name: str = "owner") -> Path:
    """An ed25519 key of the test session, in a private directory that goes when it ends."""
    if name not in _KEYS:
        directory = Path(tempfile.mkdtemp(prefix="cyberorch-test-key-"))
        atexit.register(shutil.rmtree, directory, ignore_errors=True)
        subprocess.run([doc.SSH_KEYGEN, "-q", "-t", "ed25519", "-N", "", "-C", "", "-f",
                        str(directory / "key")], check=True, capture_output=True)
        _KEYS[name] = directory / "key"
    return _KEYS[name]


def signers_line(name: str = "owner") -> bytes:
    public = key(name).with_suffix(".pub").read_text().split()[:2]
    return f'owner namespaces="{doc.NAMESPACE}" {" ".join(public)}\n'.encode()


def sign(document: bytes, *, name: str = "owner", namespace: str = doc.NAMESPACE) -> bytes:
    return subprocess.run([doc.SSH_KEYGEN, "-Y", "sign", "-f", str(key(name)), "-n", namespace],
                          input=document, check=True, capture_output=True).stdout


class Reviewer:
    """Says exactly one opinion."""

    def __init__(self, *, risk="low", sensitive=("credentials",), observations=(), ask=False):
        self.opinion = ReviewerOpinion(
            reviewer_id="test-reviewer", risk_hint=risk,
            possible_sensitive_data_hint=tuple(sensitive),
            semantic_risk_hints=tuple(observations), recommended_escalation=ask)

    def review(self, *, proposal, canonical_target):
        return self.opinion


def policy(*actions: str):
    return merge_policy(
        PolicyLayer(name="baseline_global", actions=dict.fromkeys(actions or ACTIONS, ALLOW)),
        PolicyLayer(name="emergency_overlay"), PolicyLayer(name="customer"),
        PolicyLayer(name="engagement"))


class Desk:
    """One test's registration, repository and owner."""

    def __init__(self, monkeypatch, directory: Path) -> None:
        self.monkeypatch, self.root = monkeypatch, directory / f"desk-{uuid.uuid4().hex[:8]}"
        self.root.mkdir()
        self.registered: dict[str, ApprovalRegistration] = {}
        self._git("init", "-q", "-b", "main")
        self.commit({doc.ALLOWED_SIGNERS: signers_line()})
        self.registered_commit = self._git("rev-parse", "HEAD").strip()
        self.commit({RECORD: b"{}\n", STATE: b"[]\n"})
        monkeypatch.setattr(doc, "REPO_ROOT", self.root)
        monkeypatch.setattr(doc, "local_image_id", image_id)
        monkeypatch.setattr(approval_registration, "REGISTERED", self.registered)

    def _git(self, *args: str) -> str:
        return subprocess.run(
            [doc.GIT, "-c", "user.name=t", "-c", "user.email=t@example.invalid",
             "-c", "commit.gpgsign=false", "-C", str(self.root), *args],
            check=True, capture_output=True, text=True).stdout

    def commit(self, files: dict[str, bytes | None]) -> None:
        """Commit these files; ``None`` removes one."""
        for path, content in files.items():
            file = self.root / path
            file.parent.mkdir(parents=True, exist_ok=True)
            if content is None:
                file.unlink()
            else:
                file.write_bytes(content)
        self._git("add", "-A")
        self._git("commit", "-q", "--allow-empty", "-m", "x")

    def register(self, engagement_id: str, **changed) -> ApprovalRegistration:
        values = {
            "commit": self.registered_commit, "first_record": RECORD, "state": STATE,
            "request": f"decisions/{engagement_id}.request",
            "images": {action: image_id(doc._image_ref(action)) for action in (
                *ACTIONS, "web.post", "web.render", "ad.collect", "code.scan", "code.secrets")},
            "dns_server": DNS_SERVER, "dns_network_allowlist": (DNS_NET,),
            "web_tool_network": TOOL_NET, "web_target_network": TARGET_NET, **changed}
        self.registered[engagement_id] = ApprovalRegistration(**values)
        return self.registered[engagement_id]

    def again(self, engagement_id: str, **changed) -> None:
        """The same registration with something else in it."""
        self.registered[engagement_id] = dataclasses.replace(
            self.registered[engagement_id], **changed)

    def request(self, engagement_id: str) -> str:
        """Make the request and commit it."""
        if engagement_id not in self.registered:
            self.register(engagement_id)
        with committing_scope(engagement_id) as conn:
            made = doc.generate_request(conn, engagement_id=engagement_id)
        self.commit({self.registered[engagement_id].request: made.encode()})
        return made

    def signed(self, engagement_id: str, *decisions: str) -> tuple[bytes, bytes]:
        """A new request, answered with these words in order (all APPROVE when none), signed."""
        made = self.request(engagement_id)
        words = decisions or (doc.APPROVE,) * made.count("\ndecision: ")
        document = doc.fill_in(made, [f"decision: {word}" for word in words]).encode()
        return document, sign(document)


class Owner:
    """A :class:`Desk` for a file whose tests need a person's approval and are not about the
    document. It is made at the first approval, so a test that approves nothing pays nothing."""

    def __init__(self) -> None:
        self._patched, self._directory = pytest.MonkeyPatch(), None
        self._desk: Desk | None = None
        self._documents: dict[str, tuple[bytes, bytes]] = {}

    @property
    def desk(self) -> Desk:
        if self._desk is None:
            self._directory = tempfile.TemporaryDirectory(prefix="cyberorch-test-desk-")
            self._desk = Desk(self._patched, Path(self._directory.name))
        return self._desk

    def document(self, engagement_id: str) -> tuple[bytes, bytes]:
        """The engagement's one document: it approves every proposal that waits when it is first
        asked for. Where none can be made (nothing waits, or a row that cannot be shown), signed
        words that approve nothing: what refuses then is the product, for its own reason."""
        if engagement_id not in self._documents:
            try:
                self._documents[engagement_id] = self.desk.signed(engagement_id)
            except (doc.DocumentRefused, ValueError):
                nothing = b"no document can be made of this\n"
                return nothing, sign(nothing)
        return self._documents[engagement_id]

    def close(self) -> None:
        self._patched.undo()
        if self._directory is not None:
            self._directory.cleanup()


_SIGNING: list[Owner] = []


@contextmanager
def owner_signs() -> Iterator[Owner]:
    owner = Owner()
    _SIGNING.append(owner)
    try:
        yield owner
    finally:
        _SIGNING.remove(owner)
        owner.close()


@pytest.fixture(autouse=True)
def signing() -> Iterator[Owner]:
    """Import it into a test file and its tests may call :func:`approve`."""
    with owner_signs() as owner:
        yield owner


def approve(engagement_id: str, proposal_id: str, *, conn=None, **more) -> ApprovalOutcome:
    """``grant_approval`` with a document signed for this test. Outside ``owner_signs`` nobody
    signs, and the refusal is the product's."""
    document = signature = None
    if _SIGNING:
        document, signature = _SIGNING[-1].document(engagement_id)
    given = {"engagement_id": engagement_id, "proposal_id": proposal_id, "document": document,
             "signature": signature, **more}
    if conn is not None:
        return grant_approval(conn, **given)
    with engagement_scope(engagement_id) as own:
        return grant_approval(own, **given)


def signer() -> str:
    """What ``approved_by`` and the audit record name: the identity and the key's fingerprint."""
    shown = subprocess.run([doc.SSH_KEYGEN, "-l", "-f", str(key().with_suffix(".pub"))],
                           check=True, capture_output=True, text=True).stdout
    return f"{doc.IDENTITY} {shown.split()[1]}"


def propose(engagement_id: str, action: str, target: dict, *, scope: str, reviewer=None,
            introduced: bool | None = False, reason: str = "", expected=(), task: bool = True):
    """One proposal through the pipeline, which its reviewer sends to a person."""
    discovery = {"source": "explicit_scope"}
    if introduced is not None:
        discovery["introduced_by_untrusted"] = introduced
    proposal = ProposedAction(
        action=action, target=target, reason=reason, expected_data=tuple(expected),
        authorization={"source": "engagement_scope", "scope_object_id": scope},
        discovery=discovery)
    if task:
        proposal = attach_task(engagement_id, proposal)
    outcome = propose_action(engagement_id=engagement_id, proposal=proposal,
                             reviewer=reviewer or Reviewer(), policy=policy(action),
                             agent_id="worker-1")
    assert outcome.decision == "HUMAN_APPROVAL", outcome
    return outcome.proposal_id


def ip_target(port: int | None = None, path: str | None = None, **more) -> dict:
    target: dict = {"logical_identity": {"type": "ip", "value": HOST}, **more}
    if port is not None:
        target["port"] = port
    if path is not None:
        target["path"] = path
    return target


class Lab:
    """An engagement with a range and a name in scope, classified, as the laboratory's are."""

    def __init__(self, engagement_id: str, registry) -> None:
        self.eid, self.registry = engagement_id, registry
        self.net = f"SCOPE-{engagement_id[-10:]}-NET"
        self.name = f"SCOPE-{engagement_id[-10:]}-NAME"
        registry.scope(scope_object_id=self.net, type="cidr", value=RANGE,
                       allowed_actions=["network.scan", "network.recon", "web.get", "web.post",
                                        "http.fingerprint"])
        registry.scope(scope_object_id=self.name, type="fqdn", value=NAME,
                       allowed_actions=["dns.resolve"])
        self.classify()

    def classify(self, **changed) -> None:
        self.registry.metadata(**{
            "asset_id": f"ASSET-{self.eid[-10:]}", "identity_type": "ip",
            "identity_value": HOST, "resource_class": ["network_host"],
            "data_class": ["lab_data"], "authority": "AUTHORITATIVE",
            "source": "operator_declared", **changed})

    def web(self, path: str = "/robots.txt", **more) -> str:
        return propose(self.eid, "web.get", ip_target(8080, path), scope=self.net, **more)

    def scan(self, ports: str = "8080", scan_type: str = "connect", **more) -> str:
        return propose(self.eid, "network.scan", ip_target(ports=ports, scan_type=scan_type),
                       scope=self.net, **more)

    def recon(self, **more) -> str:
        return propose(self.eid, "network.recon", ip_target(), scope=self.net, **more)

    def dns(self, server: str = DNS_SERVER, **more) -> str:
        return propose(self.eid, "dns.resolve",
                       {"logical_identity": {"type": "fqdn", "value": NAME}, "dns_server": server},
                       scope=self.name, **more)

    def fingerprint(self, source: str, path: str = "/", **more) -> str:
        return propose(self.eid, "http.fingerprint",
                       ip_target(8080, path, source_evidence_id=source), scope=self.net, **more)

    _count = itertools.count(1)

    def fetched(self, path: str = "/", *, at: datetime | None = None, status: str = "succeeded",
                ) -> str:
        """The rows of a web.get that was run: a capability, a run and its evidence."""
        mark = uuid.uuid4().hex[:12]
        url = f"http://{HOST}:8080{path}"
        with committing_scope(self.eid) as conn:
            conn.execute(text("""
                INSERT INTO capabilities (capability_id, engagement_id, agent_id, action,
                    constraints, budget, policy_version, issued_at, lease_expires_at)
                VALUES (:c, :e, 'worker-1', 'web.get', '{}'::jsonb, '{}'::jsonb, 1, now(), now())
            """), {"c": f"CAP-{mark}", "e": self.eid})
            conn.execute(text("""
                INSERT INTO tool_runs (run_id, engagement_id, capability_id, tool, tool_version,
                    normalized_target, normalized_params, execution_context,
                    execution_fingerprint, status, started_at)
                VALUES (:r, :e, :c, 'curl', 'x', :t, jsonb_build_object('url', CAST(:u AS text)),
                    '{}'::jsonb, :r, :s, now())
            """), {"r": f"RUN-{mark}", "e": self.eid, "c": f"CAP-{mark}", "t": HOST, "u": url,
                   "s": status})
            conn.execute(text("""
                INSERT INTO evidence (evidence_id, engagement_id, run_id, type, raw_artifact_path,
                    raw_sha256, raw_collected_at, derived_view, tool, tool_version)
                VALUES (:v, :e, :r, 'http_transaction', '/none', :sha, :at, '{}'::jsonb, 'curl',
                    'x')
            """), {"v": f"HTTP-{mark}", "e": self.eid, "r": f"RUN-{mark}",
                   "sha": hashlib.sha256(mark.encode()).hexdigest(),
                   "at": at or datetime.now(UTC)})
        return f"HTTP-{mark}"


def change(engagement_id: str, sql: str, **values) -> int:
    """One statement as the application's role, committed; the number of rows it touched."""
    with committing_scope(engagement_id) as conn:
        return conn.execute(text(sql), values).rowcount


def stage_of(engagement_id: str, proposal_id: str) -> tuple[str, str | None]:
    with committing_scope(engagement_id) as conn:
        return tuple(conn.execute(
            text("SELECT pipeline_stage, stage_detail FROM action_proposals WHERE proposal_id=:p"),
            {"p": proposal_id}).one())
