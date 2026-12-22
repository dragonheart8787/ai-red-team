"""K2b2: the tool images -- pinned bases, nmap's version label, no secret baked in, and
code.secrets's own deadline in its real image (plan items 253 and 254).

The table below was written and committed (commit A) before any of it was implemented or run.
Names this file needs from the implementation are looked up inside the cells, so that at commit A
the file collects and each cell fails on its own.
"""

from __future__ import annotations

import io
import json
import os
import re
import subprocess
import tarfile
import time
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from sqlalchemy import text

from tests.tool_rows import TOOL_ROWS

# ==================================== BEGIN PREREGISTERED ====================================
# K2b2 table (plan item 253). Written at commit A, before the implementation; run first at B.
#
# B  pinned bases (O3): only the three build scripts' BASE defaults change; the Dockerfiles' ARG
#    defaults stay tags (D65A-G3); .github/workflows/test.yml:161 stays a tag pull (D65A-G2).
# | B1×3 | build_semgrep/bloodhound/browser_image.sh's BASE default is exactly the pinned ref |
# |      | (PINNED below): python:3.12-slim@sha256:d348349087e7...eb70c14 for semgrep and       |
# |      | bloodhound, ubuntu:24.04@sha256:541f4bc68ba6...82f09 for the browser                  |
# | B2×3 | the script's base without its digest is the Dockerfile's ARG BASE default            |
# | B3   | tests/test_image_literals.py's _base_name strips a digest (and keeps a tag); what    |
# |      | images_builds_pull() returns holds no "@"; each script's base name is in BUILD_BASES |
# | B4   | the workflow still pulls python:3.12-slim by its tag (the line D65A-G2 removes)      |
# L  nmap's version label (O4); no version constant anywhere
# | L1   | cyberorch/nmap:local's label cyberorch.nmap_version == the version `nmap --version`  |
# |      | prints inside that image == tool_gateway.adapters.nmap.tool_version()                |
# | L2   | build_nmap_image.sh, run here into a temporary tag, writes that same label: label == |
# |      | the image's own `nmap --version` == tool_version(); the temporary image is removed   |
# K  no secret baked into a tool image (direction d). docker create + export, never started;
#    only text files (no NUL in the first 8 KiB) are read; a finding is a whole PEM private-key
#    block (BEGIN, base64 body, END), an AWS access key id (AKIA/ASIA + 16), a GitHub token
#    (gh[pousr]_ + 36) or a Slack token (xox[baprs]-...). A key embedded in a binary file is not
#    seen (nmap's libgnutls.so.30 holds self-test keys).
# | K1×6 | nmap, egress-proxy, gitleaks, semgrep, browser, bloodhound: no finding               |
# | K2   | web-target is excluded, not scanned, and the reason (a lab target; its               |
# |      | /opt/target-key.pem is the deliberate TLS key of the target) is written; scanned and  |
# |      | excluded together are exactly the cyberorch/ images CI builds                         |
# | K3   | negative control: a public certificate put into a created container is not reported  |
# | K4   | positive control: a private key, an AWS key id and a GitHub token put into a created  |
# |      | container are each reported                                                          |
# | K5   | the limitation, locked: the same private key inside a file with a NUL is not reported |
# T  code.secrets's own deadline in its real image (b; the review layer's decision of item 253)
# | T1   | dispatch_code_scan, real gitleaks image, budget 6 s (--timeout 1), a generated local |
# |      | git repo of 16 commits x 40 files of 600 KB hex (a full scan took 18.5 s here): the  |
# |      | run is FAILED, exit 1 (not 137, not -1), not timed out, duration under the budget,   |
# |      | and the raw evidence carries gitleaks' "context deadline exceeded"                    |
# J  web.render is a JSON tool
# | J1   | browser.JSON_OUTPUT is True and tool_rows' web.render json_output is True; with it,  |
# |      | tests/test_sandbox_output_cap.py's C1[web.render] and O1[web.render] (new id) expect  |
# |      | (failed, output_truncated, False); its O2[web.render] id no longer exists             |
# ===================================== END PREREGISTERED =====================================

REPO = Path(__file__).resolve().parents[1]
IMAGES = REPO / "tool_gateway" / "images"
PINNED = {
    "build_semgrep_image.sh": "python:3.12-slim@sha256:"
                              "d348349087e79cfc52b4a3eda389c62ff9cee8f71f01cafb9e0f4e3e7eb70c14",
    "build_bloodhound_image.sh": "python:3.12-slim@sha256:"
                                 "d348349087e79cfc52b4a3eda389c62ff9cee8f71f01cafb9e0f4e3e7eb70c14",
    "build_browser_image.sh": "ubuntu:24.04@sha256:"
                              "541f4bc68ba6724c7bbf055e3f8e9fd1be134f690a5521a22e7904249ed82f09",
}
DOCKERFILE = {"build_semgrep_image.sh": "semgrep.Dockerfile",
              "build_bloodhound_image.sh": "bloodhound.Dockerfile",
              "build_browser_image.sh": "browser.Dockerfile"}
SCRIPTS = sorted(PINNED)


def _script_base(script: str) -> str:
    found = re.search(r'^BASE="\$\{BASE:-([^}]+)\}"', (IMAGES / script).read_text(), re.M)
    assert found, f"{script}: no BASE default"
    return found.group(1)


def _arg_base(dockerfile: str) -> str:
    found = re.search(r"^ARG BASE=(\S+)", (IMAGES / dockerfile).read_text(), re.M)
    assert found, f"{dockerfile}: no ARG BASE"
    return found.group(1)


@pytest.mark.parametrize("script", SCRIPTS)
def test_B1_a_build_scripts_base_default_is_pinned_by_digest(script):
    assert _script_base(script) == PINNED[script]


@pytest.mark.parametrize("script", SCRIPTS)
def test_B2_the_script_and_its_dockerfile_name_the_same_base(script):
    name = _script_base(script).split("@", 1)[0]
    assert name == _arg_base(DOCKERFILE[script])


def test_B3_the_guard_reads_a_pinned_base_as_its_name():
    import tests.test_image_literals as il
    digest = "@sha256:" + "0" * 64
    assert il._base_name("python:3.12-slim" + digest) == "python:3.12-slim"
    assert il._base_name("ubuntu:24.04") == "ubuntu:24.04"
    pulled = il.images_builds_pull()
    assert not [ref for ref in pulled if "@" in ref], sorted(pulled)
    assert {il._base_name(_script_base(s)) for s in SCRIPTS} <= set(il.BUILD_BASES)


def test_B4_the_workflow_still_pulls_python_by_its_tag():
    workflow = (REPO / ".github" / "workflows" / "test.yml").read_text()
    assert "        run: docker pull python:3.12-slim\n" in workflow


# ------------------------------------------------------------------------------------------------
# L: nmap's version label
# ------------------------------------------------------------------------------------------------

LABEL = "cyberorch.nmap_version"
NMAP_IMAGE = "cyberorch/nmap:local"
#: Built by L2 from build_nmap_image.sh and removed after it (listed in test_image_literals).
TEMP_IMAGE = "cyberorch/nmap:k2b2-label-check"


def _version_in(client, ref: str) -> str:
    out = client.containers.run(ref, ["nmap", "--version"], network_mode="none", remove=True)
    found = re.search(r"Nmap version (\S+)", out.decode(errors="replace"))
    assert found, out
    return found.group(1)


def _three(ref: str) -> tuple[str | None, str, str]:
    import docker

    from tool_gateway.adapters import nmap
    client = docker.from_env()
    labels = client.images.get(ref).attrs["Config"].get("Labels") or {}
    return labels.get(LABEL), _version_in(client, ref), nmap.tool_version()


def test_L1_the_dispatched_nmap_image_carries_its_version():
    label, inside, adapter = _three(NMAP_IMAGE)
    assert label == inside == adapter, (label, inside, adapter)
    assert adapter != "unknown"


def test_L2_the_build_script_writes_the_version_it_copies():
    import docker
    done = subprocess.run([str(IMAGES / "build_nmap_image.sh")], cwd=REPO, capture_output=True,
                          text=True, timeout=300, env={**os.environ, "IMAGE": TEMP_IMAGE})
    try:
        assert done.returncode == 0, done.stderr
        label, inside, adapter = _three(TEMP_IMAGE)
        assert label == inside == adapter, (label, inside, adapter)
    finally:
        try:
            docker.from_env().images.remove(TEMP_IMAGE, force=True)
        except docker.errors.ImageNotFound:
            pass


# ------------------------------------------------------------------------------------------------
# K: no secret baked into a tool image
# ------------------------------------------------------------------------------------------------

#: The images a tool runs in, or a tool's traffic passes through. Each is scanned.
SCANNED = ("cyberorch/nmap:local", "cyberorch/egress-proxy:local", "cyberorch/gitleaks:local",
           "cyberorch/semgrep:local", "cyberorch/browser:local", "cyberorch/bloodhound:local",
           # Recon batch 1 (plan item 261): the dnsx tool image and the lab's DNS server.
           "cyberorch/dnsx:local", "cyberorch/lab-dns:local",
           # Recon batch 2 (plan item 266): the whatweb tool image.
           "cyberorch/whatweb:local")
#: Images deliberately not scanned, and why. Adding one here is a decision, not a fix.
EXCLUDED = {
    "cyberorch/web-target:local": (
        "a lab target image, not a tool path: its /opt/target-key.pem is the target's own TLS "
        "private key, generated at build on purpose so the target can serve HTTPS; the image "
        "carries no engagement secret"),
}

#: Each finding pattern, by name.
PATTERNS = {
    "pem_private_key": re.compile(
        rb"-----BEGIN ((?:[A-Z0-9]+ )*PRIVATE KEY)-----\r?\n"
        rb"(?:[A-Za-z0-9+/=:, -]*\r?\n){0,4}(?:[A-Za-z0-9+/=]{16,}\r?\n)+"
        rb"[A-Za-z0-9+/=]*\r?\n?-----END \1-----"),
    "aws_access_key_id": re.compile(rb"(?<![A-Z0-9])(?:AKIA|ASIA)[A-Z0-9]{16}(?![A-Z0-9])"),
    "github_token": re.compile(rb"(?<![A-Za-z0-9_])gh[pousr]_[A-Za-z0-9]{36}(?![A-Za-z0-9])"),
    "slack_token": re.compile(rb"(?<![A-Za-z0-9])xox[baprs]-[A-Za-z0-9-]{10,}"),
}
TEXT_PROBE = 8192


class _ChunkReader(io.RawIOBase):
    """A file over the export's chunks, so the tar is read as a stream and never held whole."""

    def __init__(self, chunks):
        self._chunks, self._rest = iter(chunks), b""

    def readable(self):
        return True

    def readinto(self, buffer):
        while not self._rest:
            try:
                self._rest = next(self._chunks)
            except StopIteration:
                return 0
        n = min(len(buffer), len(self._rest))
        buffer[:n], self._rest = self._rest[:n], self._rest[n:]
        return n


def findings_in_tar(chunks) -> list[tuple[str, str]]:
    found = []
    with tarfile.open(fileobj=io.BufferedReader(_ChunkReader(chunks)), mode="r|") as tar:
        for member in tar:
            if not member.isfile():
                continue
            data = tar.extractfile(member).read()
            if b"\0" in data[:TEXT_PROBE]:
                continue
            for kind, pattern in PATTERNS.items():
                if pattern.search(data):
                    found.append((member.name, kind))
    return found


def findings_in_container(container) -> list[tuple[str, str]]:
    return findings_in_tar(container.export())


def _created(client, ref: str):
    return client.containers.create(ref, command=["/nonexistent"], network_mode="none")


@pytest.mark.parametrize("ref", SCANNED)
def test_K1_no_secret_in_a_tool_image(ref):
    import docker
    client = docker.from_env()
    container = _created(client, ref)
    try:
        assert container.attrs["State"]["Status"] == "created"
        assert findings_in_container(container) == []
    finally:
        container.remove(force=True)


def test_K2_web_target_is_excluded_and_says_why():
    import tests.test_image_literals as il
    assert "cyberorch/web-target:local" not in SCANNED
    reason = EXCLUDED["cyberorch/web-target:local"]
    assert "lab target" in reason and "/opt/target-key.pem" in reason
    built = {ref for ref in il.images_ci_has() if ref.startswith("cyberorch/")}
    assert set(SCANNED) | set(EXCLUDED) == built
    assert not set(SCANNED) & set(EXCLUDED)


def _key_and_cert() -> tuple[bytes, bytes]:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "k2b2.test")])
    now = datetime.now(UTC)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now).not_valid_after(now + timedelta(days=1))
            .sign(key, hashes.SHA256()))
    key_pem = key.private_bytes(serialization.Encoding.PEM,
                                serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    return key_pem, cert.public_bytes(serialization.Encoding.PEM)


def _with_files(files: dict[str, bytes]) -> list[tuple[str, str]]:
    """Put ``files`` into a created (never started) python:3.12-slim container and scan it."""
    import docker
    client = docker.from_env()
    container = _created(client, "python:3.12-slim")
    try:
        archive = io.BytesIO()
        with tarfile.open(fileobj=archive, mode="w") as tar:
            for name, data in files.items():
                info = tarfile.TarInfo(name)
                info.size = len(data)
                tar.addfile(info, io.BytesIO(data))
        assert container.put_archive("/tmp", archive.getvalue())
        return [f for f in findings_in_container(container) if f[0].startswith("tmp/")]
    finally:
        container.remove(force=True)


def test_K3_a_public_certificate_is_not_reported():
    _, cert = _key_and_cert()
    assert b"BEGIN CERTIFICATE" in cert
    assert _with_files({"ca-bundle.pem": cert}) == []


def test_K4_a_private_key_and_tokens_are_reported():
    key, _ = _key_and_cert()
    aws = ("AKIA" + "K2B2" + "TESTONLY" + "ABCD").encode()          # assembled: no literal in git
    github = ("ghp_" + "k2b2" + "x" * 32).encode()
    found = _with_files({"key.pem": key, "aws.txt": b"id = " + aws + b"\n",
                         "gh.txt": b"token: " + github + b"\n"})
    assert sorted(found) == [("tmp/aws.txt", "aws_access_key_id"),
                             ("tmp/gh.txt", "github_token"),
                             ("tmp/key.pem", "pem_private_key")]


def test_K5_a_key_inside_a_binary_file_is_not_seen():
    key, _ = _key_and_cert()
    assert _with_files({"blob.bin": b"\0" + key}) == []


# ------------------------------------------------------------------------------------------------
# T: code.secrets's own deadline in its real image
# ------------------------------------------------------------------------------------------------

T_BUDGET = 6


def _big_repo(path: Path) -> Path:
    from tests.gitleaks_support import commit, git
    path.mkdir(parents=True)
    git("init", "-q", "-b", "main", cwd=path)
    for n in range(16):
        for i in range(40):
            raw = os.urandom(300_000).hex()
            (path / f"f{i}.txt").write_text(
                "\n".join(raw[j:j + 100] for j in range(0, len(raw), 100)) + "\n")
        commit(path, f"filler {n}")
    return path


def test_T1_gitleaks_ends_the_run_itself_inside_the_budget(tmp_path, engagement_id):
    from control_plane.capability.broker import Budget, issue_capability
    from control_plane.evidence.store import read_raw_artifact
    from control_plane.orchestrator.dispatch import FAILED, dispatch_code_scan
    from tests.gitleaks_support import real_sandbox
    from tests.helpers import committing_scope
    from tool_gateway.adapters import gitleaks

    repo = _big_repo(tmp_path / "big")
    target = f"file://{repo}#main"
    plan = gitleaks.build_plan(constraints={}, budget={"max_duration_seconds": T_BUDGET},
                               target=target)
    assert plan.command[plan.command.index("--timeout") + 1] == "1"
    with committing_scope(engagement_id) as conn:
        issued = issue_capability(
            conn, engagement_id=engagement_id, capability_id=f"CAP-{uuid.uuid4().hex[:10]}",
            agent_id="fake-worker", action=gitleaks.ACTION, actor="orchestrator",
            constraints={}, budget=Budget(max_duration_seconds=T_BUDGET), ttl_seconds=600)
        assert issued.issued is True, issued.reasons
        proposal_id = f"PROP-{uuid.uuid4().hex[:10]}"
        conn.execute(text("""
            INSERT INTO action_proposals (proposal_id, engagement_id, agent_id,
                request_idempotency_key, dispatch_state, action, target,
                "authorization", discovery, decision)
            VALUES (:pid, :eid, 'fake-worker', :key, 'queued', :action,
                    CAST(:target AS jsonb), CAST(:auth AS jsonb), CAST(:disc AS jsonb), 'ALLOW')
        """), {"pid": proposal_id, "eid": engagement_id, "key": f"key-{proposal_id}",
               "action": gitleaks.ACTION,
               "target": json.dumps({"logical_identity": {"type": "repo", "value": target}}),
               "auth": '{"source": "engagement_scope", "scope_object_id": "SCOPE-1"}',
               "disc": '{"source": "explicit_scope"}'})
    began = time.monotonic()
    outcome = dispatch_code_scan(engagement_id=engagement_id, proposal_id=proposal_id,
                                 capability=issued.capability, target=target,
                                 actor="orchestrator", sandbox=real_sandbox())
    took = time.monotonic() - began
    assert outcome.state == FAILED, outcome.reason
    result = outcome.result
    assert result is not None
    assert (result.exit_code, result.timed_out) == (1, False)
    assert result.duration_seconds < T_BUDGET, result.duration_seconds
    with committing_scope(engagement_id) as conn:
        row = conn.execute(text("SELECT status, exit_code FROM tool_runs WHERE run_id = :r"),
                           {"r": outcome.run_id}).mappings().one()
        path = conn.execute(text("SELECT raw_artifact_path FROM evidence WHERE run_id = :r"),
                            {"r": outcome.run_id}).scalar_one()
    assert (row["status"], row["exit_code"]) == ("failed", 1)
    assert b"context deadline exceeded" in read_raw_artifact(path)
    assert took < 120


# ------------------------------------------------------------------------------------------------
# J: web.render is a JSON tool
# ------------------------------------------------------------------------------------------------

def test_J1_web_render_is_a_json_tool():
    from tool_gateway.adapters import browser
    assert browser.JSON_OUTPUT is True
    assert TOOL_ROWS["web.render"].json_output is True
