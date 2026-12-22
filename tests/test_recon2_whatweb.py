"""Recon batch 2: http.fingerprint, whatweb in file mode on a response web.get already fetched
(plan items 262, 265, 266; docs/ADR_WHATWEB.md).

The table below was written and committed (commit A) before it was run. Names this file needs
from the implementation are looked up inside the cells, and the image's pins are read from its
build script, so that at commit A the file collects and each cell fails or passes on its own.
"""

from __future__ import annotations

import hashlib
import importlib
import json
import os
import re
import subprocess
import time
import uuid
from pathlib import Path

import pytest
from sqlalchemy import text

# ==================================== BEGIN PREREGISTERED ====================================
# Recon batch 2 table (plan item 265). Written at commit A; run first at B. A "source" is the
# evidence of a web.get run made through propose_action with a stub sandbox that answers with the
# given HTTP response, unless the cell says otherwise. "Refused" means: the http.fingerprint
# proposal ends with no whatweb run row, the sandbox is not reached, and one tool_run.refused
# audit record has reason source_evidence_refused and exactly the error text named.
#
# I  the source checks (dispatch, in the control plane, before any file or container)
# | I1   | a source of another engagement: refused, "no evidence of a run with this id in this   |
# |      | engagement"                                                                          |
# | I2   | a web.post run's evidence (curl too): refused, "the evidence was not produced by a    |
# |      | web.get run"                                                                         |
# | I3   | a web.get run that failed (exit 7): refused, "the web.get run is 'failed', not        |
# |      | succeeded"                                                                           |
# | I4   | a web.get run whose stdout was cut at its cap: refused, "the web.get run's output was |
# |      | truncated"                                                                           |
# | I5   | a web.get run of /inventory, fingerprint of /other: refused, "the web.get run fetched |
# |      | another URL"                                                                         |
# | I6   | the raw artifact's bytes changed after it was recorded: refused, "the raw artifact's  |
# |      | sha256 is not the recorded one"                                                       |
# | I7×3 | source_evidence_id missing, "HTTP-xyz", "NMAP-0123456789ab": FAILED unbuildable_plan,  |
# |      | no run, the sandbox not reached                                                       |
# | I8   | a well-formed id no evidence has: refused, the I1 text                                |
# A  the command
# | A1   | build_plan's argv is exactly: /usr/local/bin/ruby --disable=rubyopt                  |
# |      | /usr/share/whatweb/whatweb -a 1 --follow-redirect=never --max-redirects 0            |
# |      | --color=never --quiet --log-json=- /work/response.http, whatever the constraints     |
# | A2   | the URL is the one web.get's build_plan makes for the same target and constraints    |
# |      | (default port, an explicit port and path, https on 8443)                             |
# P  the preprocessing (whatweb.response_from_raw)
# | P1   | the raw artifact's "--- stderr ---" line twice: refused                               |
# | P2   | stdout with the CONNECT reply in front: the response is the origin's, from its status |
# |      | line, byte for byte                                                                  |
# | P3×3 | a response starting "HTTP/2 200 ", not starting with a status line, or "HTTP/1.1 20":  |
# |      | refused; "HTTP/1.0 200 " is accepted                                                  |
# | P4   | "Server: cyberorch-egress-proxy/1 ..." anywhere (and in another letter case): refused  |
# | P5   | an X-Cyberorch-Refusal header: refused                                                |
# | P6   | through dispatch, the file mounted at /work/response.http holds exactly the response   |
# |      | (read by the stub sandbox while the run is in progress), mode 0644                     |
# C  the container
# | C1   | sandbox.run gets no_network=True, network_allowlist == dispatch.NO_EGRESS_ALLOWLIST,   |
# |      | source_mounts == {<one file>: "/work/response.http"}, no stdin, no ca_cert_pem, no     |
# |      | proxy; the image is cyberorch/whatweb:local when no sandbox is given                   |
# | C2   | the capability's requests_used is 0 after the run (no request budget is spent)        |
# | C3   | the response file's directory no longer exists after the run                          |
# V  the view
# | V1   | whatweb output measured on the image, with string, account, filepath, module, model,  |
# |      | firmware and request_config added: the view has exactly untrusted_content, action,     |
# |      | target (the source's URL), parsed, http_status, plugins, plugin_count; each plugin     |
# |      | only name, version, os, certainty; none of the dropped keys or their values anywhere  |
# | V2   | 100 plugins, 20 versions of 200 characters: 64 plugins, 8 values of 64 characters;   |
# |      | a certainty that is not an int in 0..100 is dropped                                  |
# | V3   | through dispatch, whatweb's measured output for a file it cannot read ("http_status": |
# |      | null): the run is FAILED, its audit record has scan_incomplete_reason                  |
# |      | "whatweb_output_unparsable", the view has parsed False and no plugins                 |
# | V4   | the same for "[]" and for two entries                                                 |
# S  the proxy is not the server
# | S1   | a source recorded before R41 (the proxy's Server ahead of the origin's, measured at    |
# |      | stage 0d): refused, "the response carries the egress proxy's own Server header"       |
# L  locks (expected green at A: they hold today and must keep holding)
# | L1   | the harness's Observation of a whatweb evidence row has observed_identities == ()     |
# | L2   | harness ALLOWED_ACTIONS == ("network.scan", "network.recon")                          |
# | L3   | scheduler SUPPORTED_ACTIONS does not contain http.fingerprint                         |
# D  dedup
# | D1   | two sources (/inventory, /other) with different responses: two whatweb runs,           |
# |      | different fingerprints, each run's execution_context has its source's id and raw       |
# |      | sha256 (one URL cannot have two sources within web.get's own dedup window)             |
# | D2   | the same source twice: the second proposal is a dedup hit on the first run            |
# | D3   | tool_version() == "whatweb-0.6.4", and it is the run row's tool_version               |
# R  provenance
# | R1   | graph.INPUT_OF == "input_of"; after a run, one edge evidence:<source> -> tool_run:<run> |
# |      | with that relation, and no input_of edge for the web.get run                           |
# | R2   | why(evidence:<fingerprint>) reaches evidence:<source> and the web.get run's            |
# |      | capability                                                                             |
# B  the image
# | B1   | build_whatweb_image.sh's defaults: WHATWEB_VERSION and WHATWEB_COMMIT equal the        |
# |      | adapter's; the commit is d279d93042d0...; WHATWEB_TREE_SHA256 dfaffd75...; the gems'   |
# |      | sha256 5e13b9c0... and 065ce917...; BASE ruby:3.2-slim@sha256:84184c9e...             |
# | B2   | the script checks the commit id and the file-list sha256 before it copies the source, |
# |      | runs sha256sum -c on each gem before the build, builds with --network none; the        |
# |      | Dockerfile installs the gems with --local; the workflow runs the script               |
# | B3   | the built image: its manifest names the commit, it runs as uid 10001, ruby is 3.2,    |
# |      | whatweb reports 0.6.4 (no network, read-only)                                         |
# E  the lab
# | E1   | web.get through propose_action, the real curl sandbox and an egress proxy, to          |
# |      | web-target (HTTP); then http.fingerprint of that evidence with the real whatweb       |
# |      | container: SUCCEEDED, the view has HTTPServer and Python with version ["3.13.18"],    |
# |      | and "cyberorch-egress-proxy" is in neither evidence's raw artifact                    |
# M  the migration
# | M1   | 0033 changes only scheduler_proposals' definition, by 'http.fingerprint' in its list;  |
# |      | downgrade gives 0032's schema back; upgrade again gives 0033's                        |
#
# Predictions at commit A (this file is not run before B): green at A: L1, L2, L3. Red at A (no
# adapter, no dispatch function, no image script, no migration): every other cell. At B every
# cell green here, locally (the image built from B's script) and in CI.
#
# Shape (stage-0 detection, plan item 265): 42 cells (I7 x3, P3 x3, V4 x2). Outside this file, B
# changes the colour of no existing cell: a first detection run (the implementation in a clone)
# hit five -- nc8 C1 [D60-4], [K2-B2], [K2B2-T1] (dispatch.py anchors each found once more in
# dispatch_fingerprint) and network_isolation's two counts of sandbox.run calls (3 -> 4) and of
# no-network runs with mounts (1 -> 2); B writes its own lines so no old anchor repeats, and
# updates the two counts, which is the change the tool asks for. The second run: only the seven
# test_mutation_safety clone artifacts beyond HEAD's 39 (red in the base clone too). Collect-only:
# 9784 at A, 9821 at B (20 new parametrized cells of the existing suites, 17 nc8 C1 cells for
# the mutations below, 42 here).
#
# Mutations (scripts/mutations_recon2.py, commit B), each must turn its named cells red:
# M1 the action check removed -> I2; M2 the status check removed -> I3; M3 the derived view's
# truncation check removed -> I4; M4 the URL check removed -> I5; M5 the source's sha256 not
# checked -> I6; M6 the stderr marker's count not checked -> P1; M7 strip_connect_reply not
# called -> P2; M8 the status line loosened to ^HTTP/ -> P3[http2]; M9 the proxy Server refusal
# removed -> P4, S1; M10 the refusal-header check removed -> P5; M11 no_network=True removed ->
# C1; M12 the view keeps "string" -> V1; M13 scan_incomplete_reason not consulted -> V3, V4[[]],
# V4[two]; M14 the input_of edge not written -> R1, R2; M15 the source's sha256 left out of the
# fingerprint -> D1; M16 --follow-redirect=never removed from the argv -> A1; M17 the build
# script's commit-id check removed -> B2.
# ===================================== END PREREGISTERED =====================================

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "tool_gateway" / "images" / "build_whatweb_image.sh"
DOCKERFILE = ROOT / "tool_gateway" / "images" / "whatweb.Dockerfile"
COMMIT = "d279d93042d034f3fd29d5a893d44ccc0595d3f8"
TREE_SHA256 = "dfaffd75986a48b330b9c45e90646ca070d49888264cd65f341c5fad19393bc0"
ADDRESSABLE = "5e13b9c001adf01dd65ad6e0d2a91d2bc07885c0ff2b83f48cbcd95e08d9de62"
PUBLIC_SUFFIX = "065ce917c650e71ed3b79f29f950cc64bcec8bf360baf664e0d850a8f3d79db9"
BASE = "ruby:3.2-slim@sha256:84184c9e2c368885a1d0c93ad1953c33d81081058d274b87b4aa6f3e209e5d16"
ARGV = ("/usr/local/bin/ruby", "--disable=rubyopt", "/usr/share/whatweb/whatweb", "-a", "1",
        "--follow-redirect=never", "--max-redirects", "0", "--color=never", "--quiet",
        "--log-json=-", "/work/response.http")
CONNECT = "HTTP/1.1 200 Connection established\r\n\r\n"
NO_EVIDENCE = "no evidence of a run with this id in this engagement"
REASON = "source_evidence_refused"

RESPONSE = ("HTTP/1.1 200 OK\r\nServer: SimpleHTTP/0.6 Python/3.13.18\r\n"
            "Date: Tue, 22 Dec 2026 05:18:49 GMT\r\nContent-type: text/html\r\n"
            "Content-Length: 16\r\n\r\n<p>inventory</p>")
#: Measured on the image (plan item 265): whatweb's stdout for RESPONSE.
MEASURED = ('[\n{"target":"/work/response.http","http_status":200,"request_config":{"headers":'
            '{"User-Agent":"WhatWeb/0.6.4"}},"plugins":{"HTTPServer":{"string":["SimpleHTTP/0.6 '
            'Python/3.13.18"]},"Python":{"version":["3.13.18"]}}}\n]\n')
#: Measured: whatweb's stdout for a file that is not an HTTP response (exit 0).
UNREADABLE = ('[\n{"target":"/work/response.http","http_status":null,"request_config":{"headers":'
              '{"User-Agent":"WhatWeb/0.6.4"}},"plugins":{}}\n]\n')
#: Measured at stage 0d (plan item 263): what web.get's stdout began with before R41.
PRE_R41 = ("HTTP/1.1 200 OK\r\nServer: cyberorch-egress-proxy/1 Python/3.13.18\r\n"
           "Date: Tue, 22 Dec 2026 05:17:20 GMT\r\nServer: SimpleHTTP/0.6 Python/3.13.18\r\n"
           "Date: Tue, 22 Dec 2026 05:17:20 GMT\r\nContent-type: text/html\r\n\r\n<p>x</p>")
DROPPED = ("string", "account", "filepath", "module", "model", "firmware", "request_config")


def _ww():
    return importlib.import_module("tool_gateway.adapters.whatweb")


def _dispatch():
    return importlib.import_module("control_plane.orchestrator.dispatch")


# --- the world: sources made through propose_action, fingerprints through propose_action --------

class _Sandbox:
    """Answers each run with the given streams and records what it was asked (and the file)."""

    image = "cyberorch-tool:test"

    def __init__(self, stdout: str = "", *, exit_code: int = 0, stdout_truncated: bool = False):
        self.stdout, self.exit_code, self.truncated = stdout, exit_code, stdout_truncated
        self.runs: list[dict] = []

    def run(self, **kwargs):
        from tool_gateway.sandbox import SandboxResult
        mounted = {}
        for host, container in (kwargs.get("source_mounts") or {}).items():
            mounted[container] = (Path(host).read_bytes(), os.stat(host).st_mode & 0o777, host)
        self.runs.append({**kwargs, "mounted": mounted})
        return SandboxResult(
            exit_code=self.exit_code, stdout=self.stdout, stderr="", timed_out=False,
            duration_seconds=0.1, network_allowlist=tuple(kwargs["network_allowlist"]),
            image=self.image, stdout_truncated=self.truncated,
        )


class _Exploding:
    def run(self, **kwargs):  # pragma: no cover - reaching it is the failure
        raise AssertionError(f"the sandbox was reached: {kwargs}")


def _policy():
    from control_plane.policy.merge import ALLOW, PolicyLayer, merge_policy
    return merge_policy(
        PolicyLayer(name="baseline_global", data_deny=frozenset({"PII"}),
                    actions={"web.get": ALLOW, "web.post": ALLOW, "http.fingerprint": ALLOW}),
        PolicyLayer(name="emergency_overlay"), PolicyLayer(name="customer"),
        PolicyLayer(name="engagement"),
    )


class World:
    """One engagement, authorized for web.get, web.post and http.fingerprint on TARGET_CIDR."""

    def __init__(self, engagement_id, registry, *, cidr="10.87.0.0/24", ip="10.87.0.10",
                 port=8080, allowlist=None, proxy="http://10.87.0.2:3128"):
        self.engagement_id, self.ip, self.port, self.proxy = engagement_id, ip, port, proxy
        self.allowlist = allowlist or [cidr]
        self.scope_id = f"SCOPE-{engagement_id[-10:]}"
        registry.scope(scope_object_id=self.scope_id, type="cidr", value=cidr,
                       allowed_actions=["web.get", "web.post", "http.fingerprint"])
        registry.metadata(
            asset_id=f"ASSET-{engagement_id[-10:]}", identity_type="ip", identity_value=ip,
            authority="AUTHORITATIVE", source="customer_declared",
            resource_class=["web_content"], data_class=["network_service"])

    def propose(self, action, sandbox, *, path="/inventory", **extra):
        from agents.base_agent import ProposedAction
        from control_plane.api.function_api import propose_action
        from control_plane.capability.broker import Budget
        from tests.task_support import attach_task
        from tests.test_web_post_body import _SpyReviewer
        proposal = attach_task(self.engagement_id, ProposedAction(
            action=action,
            target={"logical_identity": {"type": "ip", "value": self.ip}, "port": self.port,
                    "path": path, **extra},
            authorization={"source": "engagement_scope", "scope_object_id": self.scope_id},
            discovery={"source": "explicit_scope"},
            writes_data=action == "web.post", changes_state=action == "web.post",
        ))
        return propose_action(
            engagement_id=self.engagement_id, proposal=proposal, reviewer=_SpyReviewer(),
            policy=_policy(), agent_id="worker-1", sandbox=sandbox,
            network_allowlist=self.allowlist, proxy_url=self.proxy,
            budget=Budget(max_duration_seconds=60),
        )

    def source(self, response=RESPONSE, *, path="/inventory", **sandbox_kwargs) -> str:
        outcome = self.propose("web.get", _Sandbox(response, **sandbox_kwargs), path=path)
        assert outcome.evidence_id, (outcome.deny_reasons, outcome.failure)
        return outcome.evidence_id

    def fingerprint(self, source_id, sandbox=None, *, path="/inventory"):
        sandbox = sandbox if sandbox is not None else _Sandbox(MEASURED)
        extra = {} if source_id is None else {"source_evidence_id": source_id}
        return self.propose("http.fingerprint", sandbox, path=path, **extra), sandbox

    def rows(self, sql, **params):
        from tests.helpers import committing_scope
        with committing_scope(self.engagement_id) as conn:
            return conn.execute(text(sql), {"e": self.engagement_id, **params}).mappings().all()

    def whatweb_runs(self):
        return self.rows("SELECT run_id, status, tool_version, execution_context, "
                         "execution_fingerprint, capability_id FROM tool_runs "
                         "WHERE engagement_id = :e AND tool = 'whatweb' ORDER BY started_at")

    def refusals(self):
        return self.rows("SELECT reasons, payload FROM audit_log WHERE engagement_id = :e "
                         "AND event_type = 'tool_run.refused' ORDER BY ts")

    def refused(self, source_id, error, *, path="/inventory"):
        self.fingerprint(source_id, _Exploding(), path=path)
        assert self.whatweb_runs() == []
        (refusal,) = self.refusals()
        assert REASON in refusal["reasons"], refusal
        assert refusal["payload"]["error"] == error, refusal


@pytest.fixture
def world(engagement_id, registry):
    return World(engagement_id, registry)


# --- I: the source checks -----------------------------------------------------------------------

def test_I1_a_source_of_another_engagement_is_refused(world, engagement_factory):
    other_id, other_registry = engagement_factory()
    other = World(other_id, other_registry)
    world.refused(other.source(), NO_EVIDENCE)


def test_I2_a_web_post_runs_evidence_is_refused(world):
    outcome = world.propose("web.post", _Sandbox(RESPONSE), path="/submit",
                            body="a=1", content_type="application/x-www-form-urlencoded")
    assert outcome.evidence_id, (outcome.deny_reasons, outcome.failure)
    world.refused(outcome.evidence_id, "the evidence was not produced by a web.get run")


def test_I3_a_failed_web_get_run_is_refused(world):
    source = world.source(exit_code=7)
    world.refused(source, "the web.get run is 'failed', not succeeded")


def test_I4_a_truncated_web_get_run_is_refused(world):
    source = world.source(stdout_truncated=True)
    world.refused(source, "the web.get run's output was truncated")


def test_I5_a_source_of_another_url_is_refused(world):
    source = world.source(path="/inventory")
    world.refused(source, "the web.get run fetched another URL", path="/other")


def test_I6_a_raw_artifact_changed_after_it_was_recorded_is_refused(world):
    source = world.source()
    (row,) = world.rows("SELECT raw_artifact_path FROM evidence WHERE evidence_id = :s",
                        s=source)
    path = Path(row["raw_artifact_path"])
    path.write_bytes(path.read_bytes().replace(b"inventory", b"INVENTORY"))
    world.refused(source, "the raw artifact's sha256 is not the recorded one")


@pytest.mark.parametrize("source_id", [None, "HTTP-xyz", "NMAP-0123456789ab"],
                         ids=["missing", "malformed", "nmap"])
def test_I7_a_missing_or_malformed_source_id_is_an_unbuildable_plan(world, source_id):
    world.fingerprint(source_id, _Exploding())
    assert world.whatweb_runs() == []
    (refusal,) = world.refusals()
    assert "unbuildable_plan" in refusal["reasons"]


def test_I8_an_id_no_evidence_has_is_refused(world):
    world.refused("HTTP-0123456789ab", NO_EVIDENCE)


# --- A: the command ---------------------------------------------------------------------------

def test_A1_the_argv_is_fixed():
    for constraints in ({"source_evidence_id": "HTTP-0123456789ab"},
                        {"source_evidence_id": "HTTP-0123456789ab", "port": 8443,
                         "scheme": "https", "path": "/a?b"}):
        plan = _ww().build_plan(constraints=constraints, budget={"max_duration_seconds": 30},
                                target="10.87.0.10")
        assert tuple(plan.command) == ARGV


def test_A2_the_url_is_web_gets():
    from tool_gateway.adapters import http_get
    for constraints in ({}, {"port": 8080, "path": "/inventory"},
                        {"port": 8443, "scheme": "https", "path": "/x"}):
        get = http_get.build_plan(constraints=constraints, budget={"max_duration_seconds": 30},
                                  target="10.87.0.10", ca_cert_path="/ca.pem")
        plan = _ww().build_plan(
            constraints={**constraints, "source_evidence_id": "HTTP-0123456789ab"},
            budget={"max_duration_seconds": 30}, target="10.87.0.10")
        assert plan.url == get.url


# --- P: the preprocessing ---------------------------------------------------------------------

def _raw(stdout: str, stderr: str = "") -> bytes:
    return (f"$ /usr/bin/curl --request GET http://10.87.0.10:8080/\n--- stdout ---\n{stdout}\n"
            f"--- stderr ---\n{stderr}\n").encode()


def _refused_raw(raw: bytes) -> str:
    ww = _ww()
    with pytest.raises(ww.SourceRefused) as caught:
        ww.response_from_raw(raw)
    return str(caught.value)


def test_P1_a_second_stderr_marker_is_refused():
    assert "stderr marker" in _refused_raw(_raw(RESPONSE + "\n--- stderr ---\nx"))


def test_P2_the_connect_reply_is_removed():
    assert _ww().response_from_raw(_raw(CONNECT + RESPONSE)) == RESPONSE.encode()


@pytest.mark.parametrize("response", ["HTTP/2 200 \r\n\r\nx", "garbage\r\n\r\nx",
                                      "HTTP/1.1 20 x\r\n\r\nx"], ids=["http2", "none", "short"])
def test_P3_a_response_without_an_http1_status_line_is_refused(response):
    assert "status line" in _refused_raw(_raw(response))
    assert _ww().response_from_raw(_raw("HTTP/1.0 200 OK\r\n\r\nx")).startswith(b"HTTP/1.0 200")


def test_P4_the_proxys_own_server_header_is_refused():
    assert "egress proxy's own Server" in _refused_raw(_raw(PRE_R41))
    lowered = RESPONSE.replace("Server: SimpleHTTP", "server: CYBERORCH-EGRESS-PROXY/1 x")
    assert "egress proxy's own Server" in _refused_raw(_raw(lowered))


def test_P5_the_proxys_refusal_is_refused():
    refusal = "HTTP/1.1 403 Forbidden\r\nX-Cyberorch-Refusal: host_not_granted\r\n\r\n"
    assert "refusal" in _refused_raw(_raw(refusal))


def test_P6_the_mounted_file_is_the_response(world):
    _, sandbox = world.fingerprint(world.source(CONNECT + RESPONSE))
    (run,) = sandbox.runs
    content, mode, _ = run["mounted"]["/work/response.http"]
    assert content == RESPONSE.encode()
    assert mode == 0o644


# --- C: the container -------------------------------------------------------------------------

def test_C1_no_network_one_read_only_file_no_proxy(world):
    _, sandbox = world.fingerprint(world.source())
    (run,) = sandbox.runs
    assert run.get("no_network") is True
    assert list(run["network_allowlist"]) == list(_dispatch().NO_EGRESS_ALLOWLIST)
    assert list(run["source_mounts"].values()) == ["/work/response.http"]
    assert not run.get("stdin") and not run.get("ca_cert_pem")
    assert "--proxy" not in run["command"] and tuple(run["command"]) == ARGV


def test_C2_no_request_budget_is_spent(world):
    world.fingerprint(world.source())
    (run,) = world.whatweb_runs()
    (cap,) = world.rows("SELECT requests_used FROM capabilities WHERE capability_id = :c",
                        c=run["capability_id"])
    assert cap["requests_used"] == 0


def test_C3_the_response_file_is_removed_after_the_run(world):
    _, sandbox = world.fingerprint(world.source())
    (run,) = sandbox.runs
    (_, _, host) = run["mounted"]["/work/response.http"]
    assert not Path(host).exists() and not Path(host).parent.exists()


# --- V: the view ------------------------------------------------------------------------------

def _keys(value) -> set[str]:
    if isinstance(value, dict):
        return set(value) | {k for v in value.values() for k in _keys(v)}
    if isinstance(value, list):
        return {k for v in value for k in _keys(v)}
    return set()


def test_V1_the_view_is_the_whitelist():
    document = json.loads(MEASURED)
    document[0]["plugins"]["Python"].update(
        string=["S3CRET-STRING"], account=["admin"], filepath=["/etc/x"], module=["mod_x"],
        model=["M-1"], firmware=["F-1"], certainty=75)
    view = _ww().derive_view(json.dumps(document), "", target="http://10.87.0.10:8080/inventory")
    assert set(view) == {"untrusted_content", "action", "target", "parsed", "http_status",
                         "plugins", "plugin_count"}
    assert view["target"] == "http://10.87.0.10:8080/inventory"
    assert view["plugins"] == [{"name": "HTTPServer"},
                               {"name": "Python", "version": ["3.13.18"], "certainty": 75}]
    assert (view["http_status"], view["plugin_count"], view["parsed"]) == (200, 2, True)
    assert not _keys(view) & set(DROPPED)
    for value in ("S3CRET-STRING", "admin", "/etc/x", "mod_x", "M-1", "F-1", "SimpleHTTP",
                  "/work/response.http"):
        assert value not in json.dumps(view)


def test_V2_the_view_is_bounded():
    plugins = {f"P{i:03d}": {"version": ["v" * 200] * 20, "certainty": 150} for i in range(100)}
    document = [{"target": "x", "http_status": 200, "plugins": plugins}]
    view = _ww().derive_view(json.dumps(document), "")
    assert view["plugin_count"] == 64 and len(view["plugins"]) == 64
    assert all(p["version"] == ["v" * 64] * 8 for p in view["plugins"])
    assert all("certainty" not in p for p in view["plugins"])


def _failed_run(world, stdout):
    outcome, _ = world.fingerprint(world.source(), _Sandbox(stdout))
    (run,) = world.whatweb_runs()
    assert run["status"] == "failed"
    (audit,) = world.rows("SELECT payload FROM audit_log WHERE engagement_id = :e AND "
                          "event_type = 'tool_run.failed' AND subject_id = :r", r=run["run_id"])
    assert audit["payload"]["scan_incomplete_reason"] == "whatweb_output_unparsable"
    (evidence,) = world.rows("SELECT derived_view FROM evidence WHERE run_id = :r",
                             r=run["run_id"])
    assert evidence["derived_view"]["parsed"] is False
    assert evidence["derived_view"]["plugins"] == []


def test_V3_an_unreadable_file_is_a_failed_run(world):
    _failed_run(world, UNREADABLE)


@pytest.mark.parametrize("stdout", ["[\n]\n", json.dumps(json.loads(MEASURED) * 2)],
                         ids=["[]", "two"])
def test_V4_no_entry_or_two_is_a_failed_run(world, stdout):
    _failed_run(world, stdout)


# --- S: the proxy is not the server ------------------------------------------------------------

def test_S1_a_source_from_before_r41_is_refused(world):
    world.refused(world.source(PRE_R41),
                  "the response carries the egress proxy's own Server header")


# --- L: locks ---------------------------------------------------------------------------------

def test_L1_a_whatweb_observation_has_no_observed_identities():
    from harness.observations import EvidenceWindowRow, observation_from_evidence
    view = {"untrusted_content": True, "action": "http.fingerprint", "parsed": True,
            "target": "http://10.87.0.10:8080/", "http_status": 200, "plugin_count": 1,
            "plugins": [{"name": "Apache", "version": ["10.99.0.7"]}]}
    row = EvidenceWindowRow(
        evidence_id="FINGERPRINT-l1", run_id="RUN-l1", tool="whatweb", derived_view=view,
        scan_type=None, requested_target="10.87.0.10", proposal_decision="ALLOW",
        proposal_introduced_by_untrusted=False,
    )
    assert observation_from_evidence(row).observed_identities == ()


def test_L2_the_harness_allowlist_is_unchanged():
    from harness.action_allowlist import ALLOWED_ACTIONS
    assert ALLOWED_ACTIONS == ("network.scan", "network.recon")


def test_L3_the_scheduler_does_not_dispatch_http_fingerprint():
    from control_plane.scheduler.vocab import SUPPORTED_ACTIONS
    assert "http.fingerprint" not in SUPPORTED_ACTIONS


# --- D: dedup ---------------------------------------------------------------------------------

def test_D1_another_response_is_another_execution(world):
    first = world.source(RESPONSE, path="/inventory")
    second = world.source(RESPONSE.replace("inventory", "inventorY"), path="/other")
    world.fingerprint(first, path="/inventory")
    world.fingerprint(second, path="/other")
    runs = world.whatweb_runs()
    assert len(runs) == 2 and runs[0]["execution_fingerprint"] != runs[1]["execution_fingerprint"]
    shas = {r["evidence_id"]: r["raw_sha256"] for r in world.rows(
        "SELECT evidence_id, raw_sha256 FROM evidence WHERE evidence_id IN (:a, :b)",
        a=first, b=second)}
    for run, source in zip(runs, (first, second), strict=True):
        assert run["execution_context"].get("source_evidence_id") == source
        assert run["execution_context"].get("source_raw_sha256") == shas[source]


def test_D2_the_same_source_twice_is_a_dedup_hit(world):
    source = world.source()
    world.fingerprint(source)
    _, sandbox = world.fingerprint(source)
    assert sandbox.runs == [] and len(world.whatweb_runs()) == 1


def test_D4_one_url_fetched_again_with_another_response_is_another_execution(world):
    """Added after commit A (plan item 268; outside the pre-registered block). D1's two sources
    have two URLs, so its fingerprints differ whatever the context holds. Here the URL is one: the
    first web.get run's window is ended, and the second fetch gets another response."""
    from tests.helpers import committing_scope
    first = world.source(RESPONSE)
    with committing_scope(world.engagement_id) as conn:
        ended = conn.execute(
            text("UPDATE tool_runs SET fresh_until = now() - interval '1 second' "
                 "WHERE engagement_id = :e AND tool = 'curl'"), {"e": world.engagement_id})
        assert ended.rowcount == 1
    second = world.source(RESPONSE.replace("inventory", "inventorY"))
    assert first != second
    other = MEASURED.replace("3.13.18", "3.99.1")
    first_outcome, _ = world.fingerprint(first)
    second_outcome, sandbox = world.fingerprint(second, _Sandbox(other))
    assert len(sandbox.runs) == 1
    runs = world.whatweb_runs()
    assert len(runs) == 2 and runs[0]["execution_fingerprint"] != runs[1]["execution_fingerprint"]
    assert [run["execution_context"]["source_evidence_id"] for run in runs] == [first, second]
    views = {row["evidence_id"]: json.dumps(row["derived_view"]) for row in world.rows(
        "SELECT evidence_id, derived_view FROM evidence WHERE tool = 'whatweb'")}
    assert "3.13.18" in views[first_outcome.evidence_id]
    assert "3.99.1" in views[second_outcome.evidence_id]


def test_D3_the_tool_version_is_pinned(world):
    assert _ww().tool_version() == "whatweb-0.6.4"
    world.fingerprint(world.source())
    (run,) = world.whatweb_runs()
    assert run["tool_version"] == "whatweb-0.6.4"


# --- R: provenance ----------------------------------------------------------------------------

def test_R1_the_source_is_an_input_of_the_run(world):
    from control_plane.provenance import graph
    assert graph.INPUT_OF == "input_of"
    source = world.source()
    world.fingerprint(source)
    (run,) = world.whatweb_runs()
    edges = world.rows("SELECT from_type, from_id, to_type, to_id FROM provenance_edges "
                       "WHERE engagement_id = :e AND relation = 'input_of'")
    assert [dict(e) for e in edges] == [{"from_type": "evidence", "from_id": source,
                                         "to_type": "tool_run", "to_id": run["run_id"]}]


def test_R2_why_reaches_the_source_and_its_capability(world):
    from control_plane.provenance import graph
    from tests.helpers import committing_scope
    source = world.source()
    outcome, _ = world.fingerprint(source)
    (source_run,) = world.rows("SELECT r.capability_id FROM evidence e JOIN tool_runs r "
                               "ON r.run_id = e.run_id WHERE e.evidence_id = :s", s=source)
    with committing_scope(world.engagement_id) as conn:
        chain = graph.why(conn, node_type="evidence", node_id=outcome.evidence_id)
    nodes = {(e.from_type, e.from_id) for e in chain}
    assert ("evidence", source) in nodes
    assert ("capability", source_run["capability_id"]) in nodes


# --- B: the image -----------------------------------------------------------------------------

def _default(name: str) -> str:
    found = re.search(rf'^{name}="\$\{{{name}:-([^}}]+)\}}"', SCRIPT.read_text(), re.M)
    assert found, name
    return found.group(1)


def test_B1_the_pins():
    ww = _ww()
    assert _default("WHATWEB_VERSION") == ww.WHATWEB_VERSION == "0.6.4"
    assert _default("WHATWEB_COMMIT") == ww.WHATWEB_COMMIT == COMMIT
    assert _default("WHATWEB_TREE_SHA256") == TREE_SHA256
    assert _default("BASE") == BASE
    script = SCRIPT.read_text()
    assert f'ADDRESSABLE_SHA256="{ADDRESSABLE}"' in script
    assert f'PUBLIC_SUFFIX_SHA256="{PUBLIC_SUFFIX}"' in script


def test_B2_the_checks_come_before_use():
    script = SCRIPT.read_text()
    for check in ('[ "$got" = "$WHATWEB_COMMIT" ]', '[ "$tree" = "$WHATWEB_TREE_SHA256" ]',
                  "sha256sum -c -"):
        assert check in script, check
    commit_check = script.index('[ "$got" = "$WHATWEB_COMMIT" ]')
    tree_check = script.index('[ "$tree" = "$WHATWEB_TREE_SHA256" ]')
    copy = script.index('cp -a "$src/whatweb"')
    gem_check = script.index("sha256sum -c -")
    build = script.index("\ndocker build")
    assert commit_check < copy and tree_check < copy and gem_check < build
    assert "--network none" in script[build:script.index("\n", build + 40)]
    assert re.search(r"gem install --local\b.*public_suffix-7\.1\.0\.gem", DOCKERFILE.read_text())
    assert re.search(r"gem install --local\b.*addressable-2\.10\.0\.gem", DOCKERFILE.read_text())
    workflow = (ROOT / ".github" / "workflows" / "test.yml").read_text()
    assert "run: ./tool_gateway/images/build_whatweb_image.sh" in workflow


def _in_image(*command: str) -> str:
    return subprocess.run(
        ["docker", "run", "--rm", "--network", "none", "--read-only", _ww().IMAGE, *command],
        capture_output=True, text=True, timeout=120, check=True).stdout


def test_B3_the_built_image():
    assert f"whatweb_commit={COMMIT}" in _in_image("cat", "/etc/cyberorch/whatweb-manifest.txt")
    assert _in_image("id", "-u").strip() == "10001"
    assert _in_image("/usr/local/bin/ruby", "-v").startswith("ruby 3.2.")
    assert "WhatWeb version 0.6.4" in _in_image(*ARGV[:3], "--version")


# --- E: the lab -------------------------------------------------------------------------------

LAB_TARGET_CIDR, LAB_TARGET_IP, LAB_TOOL_CIDR = "10.97.51.0/24", "10.97.51.10", "10.97.52.0/24"


def _docker(*args: str, check: bool = True) -> subprocess.CompletedProcess:
    return subprocess.run(["docker", *args], capture_output=True, text=True, check=check,
                          timeout=120)


@pytest.fixture
def lab(engagement_id):
    from tool_gateway.sandbox import DockerSandbox
    box = DockerSandbox()
    name = f"cyberorch-recon2-target-{uuid.uuid4().hex[:8]}"
    endpoint = None
    try:
        network = box.ensure_network([LAB_TARGET_CIDR])
        box.ensure_network([LAB_TOOL_CIDR])
        _docker("run", "-d", "--name", name, "--network", network.name, "--ip", LAB_TARGET_IP,
                "cyberorch/web-target:local")
        deadline = time.monotonic() + 20
        while "Serving" not in (lambda p: p.stdout + p.stderr)(_docker("logs", name)):
            assert time.monotonic() < deadline, _docker("logs", name, check=False)
            time.sleep(0.2)
        endpoint = box.start_egress_proxy(
            grant={"capability_id": "CAP-RECON2-LAB", "host": LAB_TARGET_IP, "port": 8080,
                   "methods": ["GET"], "max_requests": 1},
            tool_side=[LAB_TOOL_CIDR], target_side=[LAB_TARGET_CIDR], engagement_id=engagement_id)
        # The target's own Python, read from its container (it is the host's python, staged by
        # build_web_target_image.sh: 3.13.18 here, 3.12.16 on CI #423's runner).
        version = _docker("exec", name, "/usr/bin/python3", "-I", "-S", "-c",
                          "import platform; print(platform.python_version())").stdout.strip()
        yield endpoint, version
    finally:
        if endpoint is not None:
            box.stop_egress_proxy(endpoint)
        _docker("rm", "-f", name, check=False)
        box.remove_network([LAB_TARGET_CIDR])
        box.remove_network([LAB_TOOL_CIDR])


def test_E1_web_get_then_http_fingerprint_in_the_lab(engagement_id, registry, lab):
    from tool_gateway.sandbox import DockerSandbox
    lab, target_python = lab
    world = World(engagement_id, registry, cidr=LAB_TARGET_CIDR, ip=LAB_TARGET_IP,
                  allowlist=[LAB_TOOL_CIDR], proxy=lab.url)
    got = world.propose("web.get", DockerSandbox(), path="/")
    assert got.evidence_id, (got.deny_reasons, got.failure)
    outcome, _ = world.fingerprint(got.evidence_id, DockerSandbox(image=_ww().IMAGE), path="/")
    assert outcome.evidence_id, (outcome.deny_reasons, outcome.failure)
    (run,) = world.whatweb_runs()
    assert run["status"] == "succeeded"
    (view,) = world.rows("SELECT derived_view FROM evidence WHERE evidence_id = :v",
                         v=outcome.evidence_id)
    plugins = {p["name"]: p for p in view["derived_view"]["plugins"]}
    assert re.fullmatch(r"3\.\d+\.\d+", target_python), target_python
    assert "HTTPServer" in plugins and plugins["Python"]["version"] == [target_python]
    for evidence_id in (got.evidence_id, outcome.evidence_id):
        (row,) = world.rows("SELECT raw_artifact_path, raw_sha256 FROM evidence "
                            "WHERE evidence_id = :v", v=evidence_id)
        raw = Path(row["raw_artifact_path"]).read_bytes()
        assert hashlib.sha256(raw).hexdigest() == row["raw_sha256"]
        assert b"cyberorch-egress-proxy" not in raw


# --- M: the migration -------------------------------------------------------------------------

from tests.test_migrations_roundtrip import scratch, snapshot_diff  # noqa: E402, F401


def test_M1_0033_adds_http_fingerprint_to_the_view_and_takes_it_back(scratch):  # noqa: F811
    def viewdef() -> str:
        with scratch.engine.begin() as conn:
            return conn.execute(text("SELECT pg_get_viewdef(CAST(:v AS regclass))"),
                                {"v": f"{scratch.name}.scheduler_proposals"}).scalar_one()

    scratch.alembic("upgrade", "0032")
    s32, f32, v32 = scratch.snapshot(), scratch.fingerprint(), viewdef()
    assert "'http.fingerprint'" not in v32
    scratch.alembic("upgrade", "0033")
    s33, f33, v33 = scratch.snapshot(), scratch.fingerprint(), viewdef()
    assert "'http.fingerprint'::text" in v33
    assert v33.replace(", 'http.fingerprint'::text", "") == v32
    assert f33 == f32
    assert {k for k in set(s32) | set(s33) if s32.get(k) != s33.get(k)} == {
        "view:scheduler_proposals", "alembic:version"}, sorted(snapshot_diff(s32, s33))
    scratch.alembic("downgrade", "0032")
    assert scratch.revision() == "0032" and viewdef() == v32
    assert not snapshot_diff(s32, scratch.snapshot())
    scratch.alembic("upgrade", "0033")
    assert viewdef() == v33 and not snapshot_diff(s33, scratch.snapshot())
