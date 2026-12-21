"""The sandbox's uniform output cap (K2b1, plan items 251 and 252).

Each stream of a tool's output is read as it arrives and kept only up to its cap; a stream that goes
over is flagged, the container is killed and reading stops. The caps are declared per adapter and
checked when the registry is imported. A truncated JSON tool's run is FAILED; a truncated text
tool's run keeps its status and carries the flag; neither is ever a dedup cache source.

The table below was written and committed (commit A) before any of it was implemented or run.
The names this file imports from the implementation are imported inside the cells, so that at
commit A the file collects and each cell fails on its own.
"""

from __future__ import annotations

import importlib
import inspect
import subprocess
import sys
import textwrap
import threading
import uuid
from dataclasses import fields
from types import SimpleNamespace

import pytest
from sqlalchemy import text

from tests.tool_rows import TOOL_ROWS

# ==================================== BEGIN PREREGISTERED ====================================
# K2b1 table (plan item 251). Written at commit A, before the implementation; run first at B.
#
# Names the cells rely on (commit B provides them):
#   tool_gateway/output_caps.py: SANDBOX_MAX_OUTPUT_BYTES (16 MiB), DEFAULT_STDERR_CAP_BYTES
#     (256 KiB), HTTP_HEADER_ALLOWANCE_BYTES (65536), HTTP_ACTIONS, OutputCapError(ValueError),
#     check_adapter(action, module).
#   tool_gateway/sandbox.py: SandboxResult(..., stdout_truncated=False, stderr_truncated=False,
#     output_cap_bytes=None) -- the three fields last, as_dict carries them; DockerSandbox.run(...,
#     stdout_cap_bytes=None, stderr_cap_bytes=None); READER_JOIN_SECONDS.
#   control_plane/orchestrator/dispatch.py: OUTPUT_TRUNCATED = "output_truncated";
#     run_outcome(adapter, result, incomplete_reason) -> (status, incomplete_reason, cacheable);
#     evidence_raw(command, result, adapter) -> bytes; mark_output_truncation(view, result).
#   every adapter: STDOUT_CAP_BYTES, STDERR_CAP_BYTES, VIEW_EXCERPT_CHARS, JSON_OUTPUT; the two
#     http adapters HTTP_BODY_MAX_BYTES.
#
# F  streaming and truncation, a fake Docker client (deadline_helper=None, caps 10 / 6 bytes)
# | F1   | 10 bytes in two frames: kept whole, no flag, no kill, output_cap_bytes None          |
# | F2   | 11 bytes: the first 10 kept, stdout_truncated, killed once, output_cap_bytes 10      |
# | F3   | 7 bytes of stderr: 6 kept, stderr_truncated only, killed, output_cap_bytes 6         |
# | F4   | one frame over both caps: both flags, output_cap_bytes 10 (stdout's first)           |
# | F5   | under both caps: content complete, both flags False, not killed                      |
# | F6   | attach(stdout, stderr, stream, logs, demux all True) before start; logs() never read  |
# | F7   | an endless stream: no frame is pulled after the one that crossed the cap; closed     |
# | F8×7 | an invalid cap (0, -1, True, "10", 1.5, max+1 for stdout; max+1 for stderr) is      |
# |      | NotStarted and nothing was created                                                   |
# | F9   | a reader stuck past READER_JOIN_SECONDS: the stream is closed, run() returns, both   |
# |      | streams count as truncated                                                           |
# | F10  | no caps given: stdout's is the global max, stderr's 256 KiB (256 KiB + 1 truncates)  |
# | F11  | the stream is closed when start() raises                                             |
# P  propagation
# | P1   | the three fields are last, default False/False/None, and as_dict carries them        |
# | P2   | evidence_raw: untruncated is byte-for-byte the old format; a truncated stream's      |
# |      | separator says "truncated at N bytes" with the adapter's cap                         |
# | P3   | mark_output_truncation: truncated sets output_truncated True over the adapter's own  |
# |      | key; untruncated removes an adapter-written output_truncated                         |
# O  outcome (O1 decision) and dedup
# | O1×3 | a truncated JSON tool (ad.collect, code.scan, code.secrets): (FAILED,                |
# |      | output_truncated, False), also over an incoming view_failed                          |
# | O2×5 | a truncated text tool: exit 0 -> (SUCCEEDED, None, False); exit 137 -> FAILED        |
# | O3×8 | untruncated exit 0: (SUCCEEDED, None, True)                                          |
# | O4   | dispatch_scan, a truncated nmap result: caps passed to run(); the audit payload and  |
# |      | the view carry the flags; the raw has the separator; fresh_until NULL; the same      |
# |      | request again runs the sandbox again (not dedup_hit)                                 |
# | O5   | control: the same with an untruncated result is a dedup_hit                          |
# C  cap declarations
# | C1×8 | each adapter's caps and JSON_OUTPUT equal its tool row                               |
# | C2   | a cap of exactly the global max passes; one byte more is refused (either stream)     |
# | C3   | a cap <= 4 x VIEW_EXCERPT_CHARS is refused; one byte more passes                     |
# | C4   | an http stdout cap <= HTTP_BODY_MAX_BYTES + 65536 is refused; a missing body max too |
# | C5×6 | a cap that is a bool, a str, 0, negative or missing, or a non-bool JSON_OUTPUT       |
# | C6   | importing the registry with nmap's cap over the max fails; unpatched it imports      |
# | C7   | the registry imports no docker                                                       |
# | C8×4 | nmap, http_get, http_post, browser: derive_view's truncated_at is VIEW_EXCERPT_CHARS  |
# R  one real container (python:3.12-slim, no deadline helper)
# | R1   | prints far more than a 65536-byte cap then sleeps: exactly 65536 bytes kept, flagged, |
# |      | exit 137, ended well before the budget, no container left                            |
# ===================================== END PREREGISTERED =====================================

ALLOW = ["10.243.14.0/29"]
PY_IMAGE = "python:3.12-slim"
JSON_ACTIONS = sorted(a for a, r in TOOL_ROWS.items() if r.json_output)
TEXT_ACTIONS = sorted(a for a, r in TOOL_ROWS.items() if not r.json_output)
ALL_ACTIONS = sorted(TOOL_ROWS)


def _sandbox():
    return importlib.import_module("tool_gateway.sandbox")


def _caps():
    return importlib.import_module("tool_gateway.output_caps")


def _dispatch():
    return importlib.import_module("control_plane.orchestrator.dispatch")


def _module(action):
    return importlib.import_module(TOOL_ROWS[action].module)


def result(exit_code=0, stdout="Nmap done: 1 host up", stderr="", **flags):
    return _sandbox().SandboxResult(exit_code, stdout, stderr, False, 0.5, tuple(ALLOW), "fake",
                                    **flags)


# ------------------------------------------------------------------------------------------------
# the fake client: a container whose output arrives only through attach()
# ------------------------------------------------------------------------------------------------

class FakeStream:
    def __init__(self, frames, order):
        self._frames, self.order, self.closed, self.pulled = frames, order, False, 0

    def __iter__(self):
        for frame in self._frames:
            if self.closed:
                return
            self.pulled += 1
            yield frame

    def close(self):
        self.closed = True
        self.order.append("close")


class StreamContainer:
    def __init__(self, frames=(), *, exit_code=0, start_error=None):
        self.id = self.short_id = "streamcontainer"
        self.status, self.labels, self.attrs = "exited", {}, {"State": {}}
        self.order, self.kills, self.logs_calls = [], 0, 0
        self.attach_kwargs, self.stream = None, None
        self._frames, self._exit, self._start_error = frames, exit_code, start_error

    def attach(self, **kwargs):
        self.attach_kwargs = kwargs
        self.order.append("attach")
        self.stream = FakeStream(self._frames, self.order)
        return self.stream

    def attach_socket(self, **kwargs):
        raise AssertionError("no stdin in these cells")

    def start(self):
        self.order.append("start")
        if self._start_error is not None:
            raise self._start_error

    def reload(self):
        pass

    def kill(self):
        self.kills += 1
        self.order.append("kill")

    def wait(self, timeout=None):
        return {"StatusCode": 137 if self.kills else self._exit}

    def logs(self, **kwargs):
        self.logs_calls += 1
        raise AssertionError("run() must not read logs()")

    def remove(self, force=False):
        self.order.append("remove")


class StreamClient:
    def __init__(self, container):
        self.container, self.created = container, []
        outer = self

        class Images:
            def get(self, name):
                return SimpleNamespace(attrs={"Config": {"Entrypoint": None}})

        class Containers:
            def create(self, **kwargs):
                outer.created.append(kwargs)
                return outer.container

        self.images, self.containers = Images(), Containers()


def fake(container, **caps):
    sb = _sandbox().DockerSandbox(image="fake/image:none")
    sb._client = StreamClient(container)
    out = sb.run(command=["tool"], network_allowlist=ALLOW, max_duration_seconds=30,
                 no_network=True, run_id=f"RUN-CAP-{uuid.uuid4().hex[:8]}",
                 engagement_id="ENG-CAP", deadline_helper=None, **caps)
    return out, sb._client


SMALL = {"stdout_cap_bytes": 10, "stderr_cap_bytes": 6}


def test_f1_exactly_the_cap_is_kept_whole_and_not_flagged():
    c = StreamContainer([(b"12345", None), (b"67890", None)])
    r, _ = fake(c, **SMALL)
    assert (r.stdout, r.stdout_truncated, r.stderr_truncated) == ("1234567890", False, False)
    assert (c.kills, r.output_cap_bytes, r.exit_code) == (0, None, 0)


def test_f2_one_byte_over_is_cut_at_the_cap_flagged_and_killed():
    c = StreamContainer([(b"12345", None), (b"678901", None)])
    r, _ = fake(c, **SMALL)
    assert (r.stdout, r.stdout_truncated, r.stderr_truncated) == ("1234567890", True, False)
    assert (c.kills, r.output_cap_bytes) == (1, 10)


def test_f3_stderr_over_its_cap():
    c = StreamContainer([(b"ok", None), (None, b"abcdefg")])
    r, _ = fake(c, **SMALL)
    assert (r.stdout, r.stderr) == ("ok", "abcdef")
    assert (r.stdout_truncated, r.stderr_truncated, r.output_cap_bytes) == (False, True, 6)
    assert c.kills == 1


def test_f4_both_over_in_one_frame():
    c = StreamContainer([(b"x" * 11, b"y" * 7)])
    r, _ = fake(c, **SMALL)
    assert (r.stdout, r.stderr) == ("x" * 10, "y" * 6)
    assert (r.stdout_truncated, r.stderr_truncated, r.output_cap_bytes) == (True, True, 10)
    assert c.kills == 1


def test_f5_under_the_cap_is_complete_and_unflagged():
    c = StreamContainer([(b"abc", None), (None, b"err"), (b"def", b"!")])
    r, _ = fake(c, **SMALL)
    assert (r.stdout, r.stderr) == ("abcdef", "err!")
    assert (r.stdout_truncated, r.stderr_truncated, r.output_cap_bytes) == (False, False, None)
    assert c.kills == 0 and r.exit_code == 0


def test_f6_the_stream_is_attached_before_start_and_logs_is_never_read():
    c = StreamContainer([(b"abc", None)])
    fake(c, **SMALL)
    assert c.attach_kwargs == {"stdout": True, "stderr": True, "stream": True, "logs": True,
                               "demux": True}
    assert c.order.index("attach") < c.order.index("start")
    assert c.logs_calls == 0


def test_f7_reading_stops_at_the_cap():
    def endless():
        while True:
            yield (b"aaaa", None)

    c = StreamContainer(endless())
    r, _ = fake(c, **SMALL)
    assert c.stream.pulled == 3            # 4 + 4 + 4 > 10 at the third frame
    assert r.stdout == "a" * 10 and r.stdout_truncated is True
    assert c.stream.closed is True and c.kills == 1


@pytest.mark.parametrize("caps", [
    {"stdout_cap_bytes": 0}, {"stdout_cap_bytes": -1}, {"stdout_cap_bytes": True},
    {"stdout_cap_bytes": "10"}, {"stdout_cap_bytes": 1.5}, "stdout_over", "stderr_over",
], ids=["zero", "negative", "bool", "str", "float", "stdout_over_max", "stderr_over_max"])
def test_f8_an_invalid_cap_is_not_started_and_nothing_is_created(caps):
    over = _caps().SANDBOX_MAX_OUTPUT_BYTES + 1
    if caps == "stdout_over":
        caps = {"stdout_cap_bytes": over}
    elif caps == "stderr_over":
        caps = {"stderr_cap_bytes": over}
    c = StreamContainer([(b"abc", None)])
    sb = _sandbox().DockerSandbox(image="fake/image:none")
    sb._client = StreamClient(c)
    with pytest.raises(_sandbox().NotStarted):
        sb.run(command=["tool"], network_allowlist=ALLOW, max_duration_seconds=30,
               no_network=True, engagement_id="ENG-CAP", deadline_helper=None, **caps)
    assert sb._client.created == [] and c.order == []


def test_f9_a_stuck_reader_is_closed_and_the_output_counts_as_truncated(monkeypatch):
    monkeypatch.setattr(_sandbox(), "READER_JOIN_SECONDS", 0.2)
    released = threading.Event()

    def stuck():
        yield (b"abc", None)
        released.wait(30)
        return

    class ReleasingContainer(StreamContainer):
        def attach(self, **kwargs):
            stream = super().attach(**kwargs)
            original = stream.close

            def close():
                original()
                released.set()
            stream.close = close
            return stream

    c = ReleasingContainer(stuck())
    r, _ = fake(c, **SMALL)
    assert c.stream.closed is True
    assert r.stdout == "abc"
    assert (r.stdout_truncated, r.stderr_truncated) == (True, True)


def test_f10_the_defaults_are_the_global_max_and_256_kib_of_stderr():
    caps = _caps()
    assert caps.SANDBOX_MAX_OUTPUT_BYTES == 16 * 1024 * 1024
    assert caps.DEFAULT_STDERR_CAP_BYTES == 256 * 1024
    c = StreamContainer([(b"o" * 1000, b"e" * (256 * 1024 + 1))])
    r, _ = fake(c)
    assert (r.stdout_truncated, r.stderr_truncated) == (False, True)
    assert r.output_cap_bytes == 256 * 1024 and len(r.stderr) == 256 * 1024


def test_f11_the_stream_is_closed_when_start_raises():
    c = StreamContainer([(b"abc", None)], start_error=RuntimeError("boom"))
    with pytest.raises(RuntimeError):
        fake(c, **SMALL)
    assert c.stream is not None and c.stream.closed is True
    assert "remove" in c.order


# ------------------------------------------------------------------------------------------------
# P: propagation
# ------------------------------------------------------------------------------------------------

def test_p1_the_result_fields_and_as_dict():
    SandboxResult = _sandbox().SandboxResult
    assert [f.name for f in fields(SandboxResult)][-3:] == [
        "stdout_truncated", "stderr_truncated", "output_cap_bytes"]
    plain = SandboxResult(0, "o", "e", False, 0.1, tuple(ALLOW), "img")
    assert (plain.stdout_truncated, plain.stderr_truncated, plain.output_cap_bytes) == (
        False, False, None)
    assert plain.as_dict() == {
        "exit_code": 0, "timed_out": False, "duration_seconds": 0.1,
        "network_allowlist": ALLOW, "image": "img",
        "stdout_truncated": False, "stderr_truncated": False, "output_cap_bytes": None}
    cut = result(stdout_truncated=True, output_cap_bytes=2 * 1024 * 1024).as_dict()
    assert (cut["stdout_truncated"], cut["stderr_truncated"], cut["output_cap_bytes"]) == (
        True, False, 2 * 1024 * 1024)


def test_p2_the_evidence_raw_separators():
    d, nmap = _dispatch(), _module("network.scan")
    plain = d.evidence_raw(["nmap", "-sT"], result(stdout="out", stderr="err"), nmap)
    assert plain == b"$ nmap -sT\n--- stdout ---\nout\n--- stderr ---\nerr\n"
    cut = d.evidence_raw(["nmap"], result(stdout="out", stderr="err", stdout_truncated=True,
                                          stderr_truncated=True, output_cap_bytes=1), nmap)
    assert cut == (f"$ nmap\n--- stdout (truncated at {nmap.STDOUT_CAP_BYTES} bytes) ---\nout\n"
                   f"--- stderr (truncated at {nmap.STDERR_CAP_BYTES} bytes) ---\nerr\n").encode()
    only_err = d.evidence_raw(["nmap"], result(stdout="o", stderr="e", stderr_truncated=True,
                                               output_cap_bytes=1), nmap)
    assert only_err.startswith(b"$ nmap\n--- stdout ---\no\n--- stderr (truncated at ")


def test_p3_the_dispatchers_output_truncated_key_overrides_and_is_removed():
    d = _dispatch()
    adapter_view = {"untrusted_content": True, "output_truncated": False, "x": 1}
    cut = d.mark_output_truncation(dict(adapter_view), result(stdout_truncated=True,
                                                              output_cap_bytes=1))
    assert cut == {"untrusted_content": True, "output_truncated": True, "x": 1}
    whole = d.mark_output_truncation({**adapter_view, "output_truncated": True}, result())
    assert whole == {"untrusted_content": True, "x": 1}


# ------------------------------------------------------------------------------------------------
# O: the outcome of a truncated run, and dedup
# ------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("action", JSON_ACTIONS)
def test_o1_a_truncated_json_tool_is_failed_with_output_truncated(action):
    d, module = _dispatch(), _module(action)
    cut = result(exit_code=0, stdout='{"a": ', stdout_truncated=True, output_cap_bytes=1)
    assert d.run_outcome(module, cut, None) == (d.FAILED, "output_truncated", False)
    assert d.run_outcome(module, cut, d.VIEW_FAILED) == (d.FAILED, "output_truncated", False)
    assert d.OUTPUT_TRUNCATED == "output_truncated"


@pytest.mark.parametrize("action", TEXT_ACTIONS)
def test_o2_a_truncated_text_tool_keeps_its_status_and_is_not_cacheable(action):
    d, module = _dispatch(), _module(action)
    cut = dict(stdout_truncated=True, output_cap_bytes=1)
    assert d.run_outcome(module, result(exit_code=0, **cut), None) == (d.SUCCEEDED, None, False)
    assert d.run_outcome(module, result(exit_code=137, **cut), None) == (d.FAILED, None, False)


@pytest.mark.parametrize("action", ALL_ACTIONS)
def test_o3_an_untruncated_clean_run_is_succeeded_and_cacheable(action):
    d = _dispatch()
    assert d.run_outcome(_module(action), result(exit_code=0), None) == (d.SUCCEEDED, None, True)


CIDR = "10.78.0.0/24"
TARGET = "10.78.0.10"


class RecordingSandbox:
    def __init__(self, **flags):
        self.calls, self.kwargs, self.flags = 0, [], flags

    def run(self, **kwargs):
        self.calls += 1
        self.kwargs.append(kwargs)
        return _sandbox().SandboxResult(0, "Nmap done: 1 host up", "", False, 0.5, (CIDR,),
                                        "fake", **self.flags)


def _proposal(conn, engagement_id):
    proposal_id = f"PROP-{uuid.uuid4().hex[:10]}"
    conn.execute(text("""
        INSERT INTO action_proposals (proposal_id, engagement_id, agent_id,
            request_idempotency_key, dispatch_state, action, target,
            "authorization", discovery, decision)
        VALUES (:pid, :eid, 'fake-worker', :key, 'queued', 'network.scan',
                CAST(:target AS jsonb), CAST(:auth AS jsonb), CAST(:disc AS jsonb), 'ALLOW')
    """), {"pid": proposal_id, "eid": engagement_id, "key": f"key-{proposal_id}",
           "target": f'{{"logical_identity": {{"type": "ip", "value": "{TARGET}"}}}}',
           "auth": '{"source": "engagement_scope", "scope_object_id": "SCOPE-1"}',
           "disc": '{"source": "explicit_scope"}'})
    return proposal_id


def _capability(conn, engagement_id):
    from control_plane.capability.broker import Budget, issue_capability
    issued = issue_capability(
        conn, engagement_id=engagement_id, capability_id=f"CAP-{uuid.uuid4().hex[:10]}",
        agent_id="fake-worker", action="network.scan", actor="orchestrator",
        constraints={"ports": "8080", "scan_type": "connect"},
        budget=Budget(max_duration_seconds=60), ttl_seconds=60)
    assert issued.issued is True, issued.reasons
    return issued.capability


def _twice(engagement_id, sandbox):
    from control_plane.orchestrator.dispatch import dispatch_scan
    from tests.helpers import committing_scope
    outcomes = []
    with committing_scope(engagement_id) as conn:
        capability = _capability(conn, engagement_id)
        for _ in range(2):
            outcomes.append(dispatch_scan(
                engagement_id=engagement_id, proposal_id=_proposal(conn, engagement_id),
                capability=capability, target=TARGET, actor="orchestrator", sandbox=sandbox,
                network_allowlist=[CIDR]))
    return outcomes


def test_o4_a_truncated_text_run_is_recorded_flagged_and_never_reused(engagement_id):
    from control_plane.evidence.store import read_raw_artifact
    from tests.helpers import committing_scope
    nmap = _module("network.scan")
    sandbox = RecordingSandbox(stdout_truncated=True, output_cap_bytes=nmap.STDOUT_CAP_BYTES)
    first, second = _twice(engagement_id, sandbox)
    assert first.state == "succeeded" and first.dispatched is True
    assert sandbox.calls == 2 and second.reason != "dedup_hit" and second.dispatched is True
    assert sandbox.kwargs[0]["stdout_cap_bytes"] == nmap.STDOUT_CAP_BYTES
    assert sandbox.kwargs[0]["stderr_cap_bytes"] == nmap.STDERR_CAP_BYTES
    with committing_scope(engagement_id) as conn:
        fresh = conn.execute(text("SELECT fresh_until FROM tool_runs WHERE run_id = :r"),
                             {"r": first.run_id}).scalar_one()
        payload = conn.execute(text(
            "SELECT payload FROM audit_log WHERE subject_id = :r "
            "AND event_type = 'tool_run.succeeded'"), {"r": first.run_id}).scalar_one()
        ev = conn.execute(text("SELECT derived_view, raw_artifact_path FROM evidence "
                               "WHERE run_id = :r"), {"r": first.run_id}).mappings().one()
    assert fresh is None
    assert (payload["stdout_truncated"], payload["stderr_truncated"],
            payload["output_cap_bytes"]) == (True, False, nmap.STDOUT_CAP_BYTES)
    assert ev["derived_view"]["output_truncated"] is True
    raw = read_raw_artifact(ev["raw_artifact_path"])
    assert f"--- stdout (truncated at {nmap.STDOUT_CAP_BYTES} bytes) ---".encode() in raw


def test_o5_control_an_untruncated_run_is_reused(engagement_id):
    sandbox = RecordingSandbox()
    first, second = _twice(engagement_id, sandbox)
    assert first.state == "succeeded"
    assert sandbox.calls == 1 and second.reason == "dedup_hit"
    assert second.run_id == first.run_id


# ------------------------------------------------------------------------------------------------
# C: the declarations and the registry's check
# ------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("action", ALL_ACTIONS)
def test_c1_each_adapter_declares_its_rows_caps(action):
    module, row = _module(action), TOOL_ROWS[action]
    assert (module.STDOUT_CAP_BYTES, module.STDERR_CAP_BYTES) == (row.stdout_cap, row.stderr_cap)
    assert module.JSON_OUTPUT is row.json_output
    assert isinstance(module.VIEW_EXCERPT_CHARS, int)


def _decl(**over):
    base = dict(STDOUT_CAP_BYTES=1024 * 1024, STDERR_CAP_BYTES=256 * 1024,
                VIEW_EXCERPT_CHARS=4000, JSON_OUTPUT=False)
    base.update(over)
    return SimpleNamespace(**{k: v for k, v in base.items() if v is not _MISSING})


_MISSING = object()


def test_c2_the_global_max_is_the_ceiling():
    caps = _caps()
    top = caps.SANDBOX_MAX_OUTPUT_BYTES
    caps.check_adapter("x.test", _decl(STDOUT_CAP_BYTES=top, STDERR_CAP_BYTES=top))
    for stream in ("STDOUT_CAP_BYTES", "STDERR_CAP_BYTES"):
        with pytest.raises(caps.OutputCapError):
            caps.check_adapter("x.test", _decl(**{stream: top + 1}))


def test_c3_a_cap_must_exceed_the_view_excerpt():
    caps = _caps()
    with pytest.raises(caps.OutputCapError):
        caps.check_adapter("x.test", _decl(VIEW_EXCERPT_CHARS=1000, STDOUT_CAP_BYTES=4000))
    with pytest.raises(caps.OutputCapError):
        caps.check_adapter("x.test", _decl(VIEW_EXCERPT_CHARS=1000, STDERR_CAP_BYTES=4000))
    caps.check_adapter("x.test", _decl(VIEW_EXCERPT_CHARS=1000, STDOUT_CAP_BYTES=4001,
                                       STDERR_CAP_BYTES=4001))


def test_c4_an_http_stdout_cap_must_exceed_the_body_and_the_headers():
    caps = _caps()
    assert caps.HTTP_ACTIONS == frozenset({"web.get", "web.post"})
    assert caps.HTTP_HEADER_ALLOWANCE_BYTES == 65536
    edge = 262144 + 65536
    with pytest.raises(caps.OutputCapError):
        caps.check_adapter("web.get", _decl(HTTP_BODY_MAX_BYTES=262144, STDOUT_CAP_BYTES=edge))
    caps.check_adapter("web.get", _decl(HTTP_BODY_MAX_BYTES=262144, STDOUT_CAP_BYTES=edge + 1))
    with pytest.raises(caps.OutputCapError):
        caps.check_adapter("web.post", _decl())               # no HTTP_BODY_MAX_BYTES


@pytest.mark.parametrize("over", [
    {"STDOUT_CAP_BYTES": True}, {"STDOUT_CAP_BYTES": "1048576"}, {"STDOUT_CAP_BYTES": 0},
    {"STDERR_CAP_BYTES": -5}, {"STDERR_CAP_BYTES": _MISSING}, {"JSON_OUTPUT": 1},
], ids=["bool", "str", "zero", "negative", "missing", "json_not_bool"])
def test_c5_a_malformed_declaration_is_refused(over):
    caps = _caps()
    with pytest.raises(caps.OutputCapError):
        caps.check_adapter("x.test", _decl(**over))


def _import_registry(patch: str) -> subprocess.CompletedProcess:
    code = textwrap.dedent(f"""
        import tool_gateway.adapters.nmap as nmap
        {patch}
        import tool_gateway.registry
        print("imported")
    """)
    return subprocess.run([sys.executable, "-B", "-c", code], capture_output=True, text=True,
                          timeout=60, cwd=str(_repo()))


def _repo():
    from pathlib import Path
    return Path(__file__).resolve().parents[1]


def test_c6_the_registry_refuses_to_load_with_a_cap_over_the_max():
    control = _import_registry("pass")
    assert control.returncode == 0 and "imported" in control.stdout, control.stderr
    refused = _import_registry("nmap.STDOUT_CAP_BYTES = 16 * 1024 * 1024 + 1")
    assert refused.returncode != 0 and "OutputCapError" in refused.stderr


def test_c7_the_registry_imports_no_docker():
    code = "import sys, tool_gateway.registry; print('docker' in sys.modules)"
    out = subprocess.run([sys.executable, "-B", "-c", code], capture_output=True, text=True,
                         timeout=60, cwd=str(_repo()))
    assert out.stdout.strip() == "False", out.stderr


@pytest.mark.parametrize("action", ["network.scan", "web.get", "web.post", "web.render"])
def test_c8_the_views_excerpt_is_the_declared_one(action):
    module = _module(action)
    default = inspect.signature(module.derive_view).parameters["truncated_at"].default
    assert default == module.VIEW_EXCERPT_CHARS


# ------------------------------------------------------------------------------------------------
# R: one real container
# ------------------------------------------------------------------------------------------------

def test_r1_a_real_container_over_its_cap_is_cut_and_killed():
    import time

    import docker
    sandbox = _sandbox()
    sb = sandbox.DockerSandbox(image=PY_IMAGE)
    run_id = f"RUN-CAP-R1-{uuid.uuid4().hex[:8]}"
    script = textwrap.dedent("""
        import sys, time
        chunk = "z" * 65536
        for _ in range(64):
            sys.stdout.write(chunk)
        sys.stdout.flush()
        time.sleep(60)
    """)
    began = time.monotonic()
    r = sb.run(command=["python3", "-u", "-c", script], network_allowlist=ALLOW,
               max_duration_seconds=90, no_network=True, run_id=run_id,
               engagement_id="ENG-CAP", deadline_helper=None, stdout_cap_bytes=65536)
    took = time.monotonic() - began
    assert r.stdout == "z" * 65536
    assert (r.stdout_truncated, r.stderr_truncated, r.output_cap_bytes) == (True, False, 65536)
    assert r.exit_code == 137 and r.timed_out is False
    assert took < 30, took
    left = docker.from_env().containers.list(all=True,
                                             filters={"label": f"cyberorch.run_id={run_id}"})
    assert left == []
