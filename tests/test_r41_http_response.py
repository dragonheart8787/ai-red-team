"""R41: what a web.get or web.post run records of the response (plan items 263 and 264).

Two defects measured in the lab at stage 0d (plan item 263): the egress proxy put its own Server
and Date ahead of the origin's on every forwarded response, and over HTTPS curl --include prints
the proxy's CONNECT reply first, which the shared parser took for the response.

The table below was written and committed (commit A) before any of it was implemented or run.
Names this file needs from the implementation are looked up inside the cells, so that at commit A
the file collects and each cell fails or passes on its own.
"""

from __future__ import annotations

import hashlib
import http.server
import importlib
import socket
import subprocess
import threading
import time
import uuid
from pathlib import Path

import pytest

# ==================================== BEGIN PREREGISTERED ====================================
# R41 table (plan item 263). Written at commit A, before the implementation; run first at B.
#
# P  the egress proxy (tool_gateway/egress_proxy.py), in-process unless marked lab. The origin
#    is this file's own server, which writes exactly the status line and headers a cell gives it.
# | P1   | origin sends Server: origin-srv/1 and a Date: the forwarded response has exactly one  |
# |      | Server line, origin-srv/1, and exactly one Date line, the origin's                    |
# | P2   | origin sends neither Server nor Date: the forwarded response has neither             |
# | P3   | origin sends a Date and no Server: exactly that one Date line, no Server line        |
# | P4   | origin sends Keep-Alive, Connection, its own Content-Length and X-Origin: Keep-Alive  |
# |      | and the origin's Connection value are not forwarded, X-Origin is, and there is       |
# |      | exactly one Content-Length, equal to the body's length (the existing handling)        |
# | P5a  | a request the grant does not cover: the proxy's own refusal still carries the proxy's |
# |      | Server (cyberorch-egress-proxy/1 ...) and X-Cyberorch-Refusal                         |
# | P5b  | an origin that cannot be reached: the proxy's own 502 still carries the proxy's      |
# |      | Server                                                                                |
# | P6a  | lab: web.get's real argv (build_plan), curl in the nmap image, the egress-proxy      |
# |      | image, web-target, HTTP: stdout has exactly one Server line, web-target's            |
# |      | (SimpleHTTP/...), and no cyberorch-egress-proxy anywhere; derive_view's headers say   |
# |      | the same. The proxy image must hold this checkout's egress_proxy.py (sha256 checked; |
# |      | a stale image fails the cell rather than passing it)                                  |
# | P6b  | the same over HTTPS (8443, the engagement CA, --cacert): stdout starts with the      |
# |      | CONNECT reply (the raw output is not changed); derive_view: status 200, content_type |
# |      | text/html, headers.server web-target's                                                |
# | P7   | a forwarded response is still in the proxy's access log: one ALLOW record with the    |
# |      | origin's status. (The handler's log_message is a no-op, so log_request writes         |
# |      | nothing; the access log is PolicyProxy.access_log, printed by the proxy when verbose.) |
# W  the shared parser (tool_gateway/adapters/_http.py) and what dispatch records
# | W1   | web.get derive_view of CONNECT reply + origin 200 with headers: status, http_version, |
# |      | headers, content_type, content_length and body_excerpt are the origin's               |
# | W2   | CONNECT reply + origin 302 with Location: status 302, location_header, and           |
# |      | redirect_not_followed True                                                            |
# | W3   | CONNECT reply + origin 404: status 404                                                |
# | W4   | a plain HTTP response whose body contains the CONNECT reply text: body_excerpt holds  |
# |      | it unchanged, status and headers from the first block                                |
# | W5   | stdout that starts with the CONNECT reply and has no status line after it: not       |
# |      | stripped (status 200 from it, body_excerpt is what followed)                          |
# | W6   | web.post's derive_view, input as W1: the same fields                                  |
# | W7   | propose_action -> dispatch -> evidence for a web.get whose sandbox answers with the  |
# |      | CONNECT reply + a 302: the evidence row's derived_view has 302 and the Location       |
# | W8   | _http.CONNECT_REPLY is, byte for byte, what egress_proxy.py writes after a CONNECT    |
#
# Predictions at commit A (this file is not run before B). Red at A: P1, P2, P3 (the proxy's own
# Server/Date are there), P6a, P6b, W1, W2, W3, W6, W7, W8 (no stripping, no constant). Green at
# A, and must stay green: P4, P5a, P5b, P7, W4, W5. At B every cell green here; P6a/P6b need the
# proxy image built from B's source, which CI does and the local run does first.
#
# Shape (stage 0d detection, plan item 263): with both changes in a clone and the proxy image
# rebuilt from it, the full suite changed no existing cell (only the clone's 7 known
# test_mutation_safety cells, red in the unchanged clone too). So B adds this file's cells and
# nc8 C1's one cell per new mutation, and changes no other count. No pre-registered block changes.
#
# Mutations (scripts/mutations_r41.py, commit B), each must turn its named cells red:
# M1 the proxy's send_response is back -> P1, P2, P3; M2 the ALLOW access record of a forwarded
# response is no longer written -> P7 (in place of "log_request removed", which is an equivalent
# mutation: the handlers' log_message is a no-op); M3 the CONNECT reply is not stripped -> W1,
# W2, W3, W6, W7; M4 the CONNECT reply text is stripped wherever it occurs -> W4; M5 it is
# stripped with no status line after it -> W5; M6 only its first line is stripped -> W1.
# ===================================== END PREREGISTERED =====================================

ROOT = Path(__file__).resolve().parents[1]
PROXY_SOURCE = ROOT / "tool_gateway" / "egress_proxy.py"
LOCAL = "127.0.0.1"
ORIGIN_DATE = "Mon, 01 Jan 2024 00:00:00 GMT"
CONNECT = "HTTP/1.1 200 Connection established\r\n\r\n"
BODY = b"<p>inventory</p>"

ORIGIN_200 = (
    "HTTP/1.1 200 OK\r\nServer: SimpleHTTP/0.6 Python/3.13.18\r\n"
    "Date: Tue, 22 Dec 2026 05:18:49 GMT\r\nContent-type: text/html\r\n"
    "Last-Modified: Mon, 21 Dec 2026 10:00:45 GMT\r\nContent-Length: 16\r\n\r\n"
    "<p>inventory</p>"
)
ORIGIN_302 = (
    "HTTP/1.1 302 Found\r\nServer: origin-srv/1\r\nLocation: http://10.87.0.10:8080/admin\r\n"
    "Content-Length: 0\r\n\r\n"
)
ORIGIN_404 = (
    "HTTP/1.1 404 Not Found\r\nContent-Type: text/html\r\nContent-Length: 9\r\n\r\nnot found"
)


# --- the in-process origin and a raw client ----------------------------------------------------

class _Origin:
    """An origin that writes exactly the status line and headers it is given (no Server/Date of
    its own: send_response_only)."""

    def __init__(self, headers: list[tuple[str, str]], status: int = 200) -> None:
        spec = (status, headers)

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *args: object) -> None:
                pass

            def do_GET(self) -> None:  # noqa: N802
                self.send_response_only(spec[0])
                for name, value in spec[1]:
                    self.send_header(name, value)
                self.end_headers()
                self.wfile.write(BODY)

        self._server = http.server.ThreadingHTTPServer((LOCAL, 0), Handler)
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)

    def __enter__(self) -> _Origin:
        self._thread.start()
        return self

    def __exit__(self, *exc: object) -> None:
        self._server.shutdown()
        self._server.server_close()

    @property
    def port(self) -> int:
        return self._server.server_address[1]


def _proxy_for(port: int, host: str = LOCAL):
    from tool_gateway.egress_proxy import Grant, PolicyProxy
    grant = Grant(capability_id="CAP-R41", host=host, port=port,
                  methods=frozenset({"GET"}), max_requests=5)
    return PolicyProxy(grant, bind=(LOCAL, 0))


def _raw_get(proxy, url: str) -> tuple[str, list[tuple[str, str]], bytes]:
    """One absolute-form GET at the proxy; the status line, every header line, the body."""
    with socket.create_connection((LOCAL, proxy.port), timeout=10) as conn:
        conn.sendall(f"GET {url} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n".encode())
        data = b""
        while True:
            chunk = conn.recv(65536)
            if not chunk:
                break
            data += chunk
    head, _, body = data.partition(b"\r\n\r\n")
    lines = head.decode("latin-1").split("\r\n")
    headers = [tuple(part.strip() for part in line.split(":", 1)) for line in lines[1:]]
    return lines[0], headers, body


def _values(headers, name: str) -> list[str]:
    return [value for key, value in headers if key.lower() == name.lower()]


def _forwarded(origin_headers, status: int = 200):
    with _Origin(origin_headers, status) as origin:
        proxy = _proxy_for(origin.port)
        with proxy:
            status_line, headers, body = _raw_get(proxy, f"http://{LOCAL}:{origin.port}/")
        return status_line, headers, body, proxy


# --- P: the proxy ------------------------------------------------------------------------------

def test_P1_the_origins_server_and_date_are_the_only_ones():
    status_line, headers, _, _ = _forwarded(
        [("Server", "origin-srv/1"), ("Date", ORIGIN_DATE), ("Content-Length", str(len(BODY)))])
    assert status_line == "HTTP/1.1 200 OK"
    assert _values(headers, "Server") == ["origin-srv/1"]
    assert _values(headers, "Date") == [ORIGIN_DATE]


def test_P2_an_origin_without_server_or_date_gets_neither():
    _, headers, _, _ = _forwarded([("Content-Length", str(len(BODY)))])
    assert _values(headers, "Server") == []
    assert _values(headers, "Date") == []


def test_P3_the_origins_date_alone():
    _, headers, _, _ = _forwarded([("Date", ORIGIN_DATE), ("Content-Length", str(len(BODY)))])
    assert _values(headers, "Date") == [ORIGIN_DATE]
    assert _values(headers, "Server") == []


def test_P4_hop_by_hop_and_content_length_are_handled_as_before():
    _, headers, body, _ = _forwarded(
        [("Keep-Alive", "timeout=5"), ("Connection", "keep-alive"), ("X-Origin", "a"),
         ("Content-Length", str(len(BODY)))])
    assert _values(headers, "Keep-Alive") == []
    assert "keep-alive" not in [v.lower() for v in _values(headers, "Connection")]
    assert _values(headers, "X-Origin") == ["a"]
    assert _values(headers, "Content-Length") == [str(len(BODY))]
    assert body == BODY


def test_P5a_the_proxys_own_refusal_keeps_the_proxys_server():
    with _Origin([("Content-Length", str(len(BODY)))]) as origin:
        proxy = _proxy_for(origin.port)
        with proxy:
            status_line, headers, _ = _raw_get(proxy, f"http://{LOCAL}:{origin.port + 1}/")
    assert " 200 " not in status_line
    (server,) = _values(headers, "Server")
    assert server.startswith("cyberorch-egress-proxy/1")
    assert _values(headers, "X-Cyberorch-Refusal")


def test_P5b_the_proxys_own_502_keeps_the_proxys_server():
    with socket.socket() as probe:
        probe.bind((LOCAL, 0))
        closed_port = probe.getsockname()[1]
    proxy = _proxy_for(closed_port)
    with proxy:
        status_line, headers, _ = _raw_get(proxy, f"http://{LOCAL}:{closed_port}/")
    assert status_line.startswith("HTTP/1.1 502")
    (server,) = _values(headers, "Server")
    assert server.startswith("cyberorch-egress-proxy/1")


def test_P7_a_forwarded_response_is_in_the_access_log():
    _, _, _, proxy = _forwarded([("Content-Length", str(len(BODY)))], status=203)
    allowed = [r for r in proxy.access_log if r.decision == "ALLOW"]
    assert [(r.method, r.status) for r in allowed] == [("GET", 203)]


# --- P6: the lab --------------------------------------------------------------------------------

LAB_TARGET_CIDR, LAB_TARGET_IP = "10.97.41.0/24", "10.97.41.10"
LAB_TOOL_CIDR = "10.97.42.0/24"


def _docker(*args: str, check: bool = True) -> subprocess.CompletedProcess:
    return subprocess.run(["docker", *args], capture_output=True, text=True, check=check,
                          timeout=120)


@pytest.fixture(scope="module")
def lab():
    from tool_gateway.sandbox import PROXY_IMAGE, DockerSandbox
    in_image = _docker("run", "--rm", "--entrypoint", "/usr/bin/python3", PROXY_IMAGE, "-I", "-S",
                       "-c", "import hashlib;print(hashlib.sha256(open('/opt/egress_proxy.py',"
                       "'rb').read()).hexdigest())").stdout.strip()
    here = hashlib.sha256(PROXY_SOURCE.read_bytes()).hexdigest()
    assert in_image == here, (
        f"{PROXY_IMAGE} holds egress_proxy.py {in_image}, this checkout {here}: rebuild it with "
        "tool_gateway/images/build_egress_proxy_image.sh")
    box = DockerSandbox()
    name = f"cyberorch-r41-target-{uuid.uuid4().hex[:8]}"
    try:
        network = box.ensure_network([LAB_TARGET_CIDR])
        box.ensure_network([LAB_TOOL_CIDR])
        _docker("run", "-d", "--name", name, "--network", network.name, "--ip", LAB_TARGET_IP,
                "cyberorch/web-target:local")
        deadline = time.monotonic() + 20
        while "Serving HTTPS" not in (lambda p: p.stdout + p.stderr)(_docker("logs", name)):
            assert time.monotonic() < deadline, _docker("logs", name, check=False)
            time.sleep(0.2)
        yield box
    finally:
        _docker("rm", "-f", name, check=False)
        box.remove_network([LAB_TARGET_CIDR])
        box.remove_network([LAB_TOOL_CIDR])


def _lab_get(box, scheme: str, port: int):
    from control_plane.tls.engagement_ca import generate_ca, sign_leaf
    from tool_gateway.adapters import http_get
    from tool_gateway.sandbox import TOOL_CA_PATH
    tls = scheme == "https"
    ca = generate_ca("ENG-R41")
    leaf = sign_leaf(ca, LAB_TARGET_IP)
    endpoint = box.start_egress_proxy(
        grant={"capability_id": "CAP-R41-LAB", "host": LAB_TARGET_IP, "port": port,
               "methods": ["GET"], "max_requests": 1},
        tool_side=[LAB_TOOL_CIDR], target_side=[LAB_TARGET_CIDR],
        **({"leaf_cert_pem": leaf.leaf_cert_pem, "leaf_key_pem": leaf.leaf_key_pem}
           if tls else {}))
    try:
        plan = http_get.build_plan(
            constraints={"method": "GET", "port": port, "scheme": scheme, "path": "/"},
            budget={"max_duration_seconds": 30}, target=LAB_TARGET_IP, proxy_url=endpoint.url,
            ca_cert_path=TOOL_CA_PATH if tls else None)
        result = box.run(command=list(plan.command), network_allowlist=[LAB_TOOL_CIDR],
                         max_duration_seconds=30, ca_cert_pem=ca.cert_pem if tls else None,
                         stdout_cap_bytes=http_get.STDOUT_CAP_BYTES,
                         stderr_cap_bytes=http_get.STDERR_CAP_BYTES)
    finally:
        box.stop_egress_proxy(endpoint)
    assert result.exit_code == 0, result.stderr
    return result, http_get.derive_view(result.stdout, result.stderr)


def _server_lines(stdout: str) -> list[str]:
    head = stdout.split("\r\n\r\n<", 1)[0]
    return [line for line in head.split("\r\n") if line.lower().startswith("server:")]


def test_P6a_lab_http_has_the_targets_server_only(lab):
    result, view = _lab_get(lab, "http", 8080)
    assert "cyberorch-egress-proxy" not in result.stdout
    (line,) = _server_lines(result.stdout)
    assert line.startswith("Server: SimpleHTTP/")
    assert view["headers"]["server"].startswith("SimpleHTTP/")


def test_P6b_lab_https_has_the_targets_response(lab):
    result, view = _lab_get(lab, "https", 8443)
    assert result.stdout.startswith(CONNECT)
    assert "cyberorch-egress-proxy" not in result.stdout
    (line,) = _server_lines(result.stdout)
    assert line.startswith("Server: SimpleHTTP/")
    assert view["status_code"] == 200
    assert view["content_type"] == "text/html"
    assert view["headers"]["server"].startswith("SimpleHTTP/")


# --- W: the parser and the record -------------------------------------------------------------

def _get_view(stdout: str) -> dict:
    return importlib.import_module("tool_gateway.adapters.http_get").derive_view(stdout, "")


def test_W1_after_a_connect_reply_the_view_is_the_origins():
    view = _get_view(CONNECT + ORIGIN_200)
    assert view["status_code"] == 200 and view["http_version"] == "1.1"
    assert view["headers"]["server"] == "SimpleHTTP/0.6 Python/3.13.18"
    assert view["content_type"] == "text/html"
    assert view["content_length"] == "16"
    assert view["body_excerpt"] == "<p>inventory</p>"


def test_W2_a_redirect_over_https_is_seen():
    view = _get_view(CONNECT + ORIGIN_302)
    assert view["status_code"] == 302
    assert view["location_header"] == "http://10.87.0.10:8080/admin"
    assert view["redirect_not_followed"] is True


def test_W3_a_404_over_https_is_a_404():
    assert _get_view(CONNECT + ORIGIN_404)["status_code"] == 404


def test_W4_the_text_inside_a_body_is_left_alone():
    body = "before " + CONNECT + "HTTP/1.1 500 x\r\n\r\nafter"
    stdout = f"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n{body}"
    view = _get_view(stdout)
    assert view["status_code"] == 200
    assert view["content_type"] == "text/plain"
    assert view["body_excerpt"] == body


def test_W5_a_connect_reply_with_no_response_after_it_is_not_stripped():
    view = _get_view(CONNECT + "garbage that is not a status line")
    assert view["status_code"] == 200
    assert view["headers"] == {}
    assert view["body_excerpt"] == "garbage that is not a status line"


def test_W6_web_post_reads_the_same():
    view = importlib.import_module("tool_gateway.adapters.http_post").derive_view(
        CONNECT + ORIGIN_200, "")
    assert view["status_code"] == 200
    assert view["headers"]["server"] == "SimpleHTTP/0.6 Python/3.13.18"
    assert view["content_type"] == "text/html"
    assert view["body_excerpt"] == "<p>inventory</p>"


def test_W7_dispatch_records_the_origins_redirect(engagement_id, registry):
    from agents.base_agent import ProposedAction
    from tests import test_web_post_body as wpb
    from tests.task_support import attach_task
    scope_id = wpb._authorize(registry, engagement_id)
    sandbox = wpb._CurlStubSandbox(reply=CONNECT + ORIGIN_302)
    proposal = attach_task(engagement_id, ProposedAction(
        action="web.get",
        target={"logical_identity": {"type": "ip", "value": wpb.TARGET_IP},
                "port": wpb.TARGET_PORT, "path": "/inventory"},
        authorization={"source": "engagement_scope", "scope_object_id": scope_id},
        discovery={"source": "explicit_scope"}, writes_data=False, changes_state=False,
    ))
    outcome, _, _ = wpb._propose(engagement_id, proposal, sandbox=sandbox)
    assert outcome.evidence_id, (outcome.deny_reasons, outcome.approval_reasons, outcome.failure)
    (evidence,) = wpb._rows(engagement_id, "SELECT derived_view FROM evidence")
    assert evidence["derived_view"]["status_code"] == 302
    assert evidence["derived_view"]["location_header"] == "http://10.87.0.10:8080/admin"


def test_W8_the_constant_is_what_the_proxy_writes():
    constant = importlib.import_module("tool_gateway.adapters._http").CONNECT_REPLY
    assert constant == CONNECT
    written = 'self.wfile.write(b"HTTP/1.1 200 Connection established\\r\\n\\r\\n")'
    assert PROXY_SOURCE.read_text().count(written) == 1
    assert constant.encode() == b"HTTP/1.1 200 Connection established\r\n\r\n"
