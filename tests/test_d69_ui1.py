"""D69-UI-1 (plan item 224): the operator console's backend, simulation mode only.

``operator_console/`` is a new top-level package: a FastAPI app bound to the loopback address, one
random token per start, a scripted simulation (no model, no container, no socket) and a runner that
enrols a simulation engagement, runs ``scripts/run_harness.py`` over it and always withdraws it.
``control_plane/web/`` (D29) is not changed and not mounted. The table below is written before the
package exists; each cell imports what the change adds inside its own body, so that before the
change every cell fails on its own.

The cells that need a database use the test database as ``cyberorch_app`` (and the roles the
package itself connects as); the cells that run the runner start it as a child process. No cell
calls a model, starts a container or sends anything on the network: the only sockets are the
loopback sockets of S1.
"""

from __future__ import annotations

import ast
import contextlib
import hashlib
import os
import re
import select
import signal
import socket
import subprocess
import sys
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import text

from tests import residue

ROOT = Path(__file__).resolve().parents[1]
PACKAGE = ROOT / "operator_console"

# BEGIN PREREGISTERED
# (plan item 224; written before the module, not to be changed after it)
#
# Rules only, and the constants the cells compare with. ``operator_console.app.create_app(*,
# token, port)`` returns the FastAPI app; ``python -m operator_console --host H --port P`` is the
# launcher; ``operator_console.runner.main(argv)`` is the child process (``--engagement E --events
# PATH``), its observer class is ``operator_console.runner.EventObserver`` and it reaches the
# harness only as ``run_harness.main`` and ``manage_harness_enrolment.register`` / ``.withdraw``
# of ``scripts``; ``operator_console.simulation`` holds ``SimulationSandbox``,
# ``SimulationSupervisor``, ``SimulationWorker`` and ``build``; ``operator_console.engagements``'s
# ``create_simulation_engagement()`` makes a simulation engagement. The launcher accepts exactly
# the hosts of HOSTS_ACCEPTED, prints one line ``http://<host>:<port>/#token=<token>`` (an IPv6
# host in brackets, the token 43 URL-safe characters) and listens; any other host ends it non-zero
# before it listens and prints no token. Every request must carry a Host of one of the three
# loopback forms with the app's port (400 otherwise), an Origin, when present, of one of their
# http:// forms (403 otherwise), and, on every /api route, the header TOKEN_HEADER equal to the
# token (403 otherwise; the comparison is ``hmac.compare_digest``). The routes are exactly ROUTES.
# A path parameter that does not match its pattern is refused with 422 before anything is read. No
# request model has a free-text field: a string property is an enum or has a pattern. The approver
# and the denier are "operator-ui", fixed by the server. Reads use ui_reader_scope; approve and
# deny use the D68/D24 functions of control_plane.api.approvals. The simulation engagement has the
# id ENG-SIM-<12 hex>, customer CUST-SIM, one cidr scope object 10.82.0.0/24 with network.scan and
# network.recon, and an engagement-layer policy allowing the two; a missing global baseline is an
# error answer (409), not a publication. A run is a child process; it enrols (purpose harness_lab,
# actor "operator-ui"), runs run_harness.main with the factory FACTORY and the bounds BOUNDS, and
# withdraws in a finally block (also after an exception, a SIGTERM and a non-zero code); its exit
# code is run_harness's; when the lock is held (2) it is reported and not retried. Events are one
# JSON object per line with a "type" of EVENT_TYPES and a running "seq".
MODULE = "operator_console"
PLAN_ITEM = "plan item 224"
TOKEN_HEADER = "X-Operator-Token"
ACTOR = "operator-ui"
FACTORY = "operator_console.simulation:build"
APPROVED_FACTORIES = ("tests.harness_h5c2_roles:build", "tests.harness_h7_roles:build", FACTORY)
HOSTS_ACCEPTED = ("127.0.0.1", "::1")
HOSTS_REFUSED = ("0.0.0.0", "192.168.1.20", "", "::", "localhost")
BOUNDS = {"window_limit": 25, "max_rounds": 8, "max_model_calls": 8, "no_progress_limit": 3,
          "live_task_limit": 10, "max_minutes": 10}
EXIT_CODES_OF_A_RUN = (0, 13, 14)
EVENT_TYPES = ("enrolled", "banner", "refusal", "call", "round", "stop", "withdrawn", "error")
ROUTES = {
    ("/", "GET"),
    ("/api/sim/engagements", "POST"),
    ("/api/engagements/{eid}/overview", "GET"),
    ("/api/engagements/{eid}/findings", "GET"),
    ("/api/engagements/{eid}/approvals", "GET"),
    ("/api/engagements/{eid}/tasks/{tid}/history", "GET"),
    ("/api/engagements/{eid}/runs", "POST"),
    ("/api/runs/{run_id}", "GET"),
    ("/api/runs/{run_id}/events", "GET"),
    ("/api/runs/{run_id}/stop", "POST"),
    ("/api/engagements/{eid}/approvals/{pid}/approve", "POST"),
    ("/api/engagements/{eid}/approvals/{pid}/deny", "POST"),
}
#: a value that matches each path parameter's pattern, and one that does not
PARAMS_OK = {"eid": "ENG-SIM-0123456789ab", "tid": "TASK-0123456789", "pid": "PROP-0123456789",
             "run_id": "SIMRUN-0123456789ab"}
PARAMS_BAD = {"eid": ("ENG-TEST-0123456789ab", "ENG-SIM-0123456789AB", "x; DROP TABLE tasks"),
              "tid": ("TASK-xyz", "../etc/passwd"), "pid": ("PROP-0123", "PROP-0123456789ab"),
              "run_id": ("SIMRUN-0123", "run 1")}
#: the sha256 of control_plane/web/app.py and its static/index.html at commit 7a30b47
D29_SHA256 = {
    "control_plane/web/app.py":
        "9af476bbc53bc2168f875ffe3e59f808244ab80052d5f8dc09ee40606f4332bf",
    "control_plane/web/static/index.html":
        "f5da2ccd02d63f7b52648ba3717fb95fdde1d2773e7f15d1834b7f1d21b637e4",
}
#: modules the whole package never imports; and, of the agents.llm package, the only two modules
#: it may import (the base classes the scripted roles inherit; harness.banner_facts imports them)
FORBIDDEN_IN_PACKAGE = ("anthropic", "scripts.run_shadow", "scripts.shadow_lab", "agents.llm")
ALLOWED_AGENTS_LLM = ("agents.llm.supervisor_base", "agents.llm.worker_base")
#: modules operator_console/simulation.py never imports, and names it never mentions
FORBIDDEN_IN_SIMULATION = ("socket", "docker", "subprocess", "requests", "urllib", "http")
FORBIDDEN_NAMES_IN_SIMULATION = ("DockerSandbox", "ensure_image", "ensure_network")
#
# | id  | situation                                               | expected                       |
# |-----|---------------------------------------------------------|--------------------------------|
# | S1  | the launcher with each of HOSTS_ACCEPTED; with each of  | accepted: the line is printed, |
# |     | HOSTS_REFUSED                                           | the address listens; refused:  |
# |     |                                                         | non-zero, no token, no listen  |
# | S2  | each /api route of ROUTES with no token, a wrong token, | 403, 403, not 403              |
# |     | the right token; the app's source                       | and hmac.compare_digest is     |
# |     |                                                         | called on the token            |
# | S3  | Host "evil.example", "127.0.0.1:<other port>", no Host; | 400; and the three loopback    |
# |     | the three loopback forms with the port                  | forms are not refused          |
# | S4  | an /api request with the right token and a cross-site   | 403; and no Origin or a        |
# |     | Origin (and "null"); no Origin; each same-origin one    | same-origin one is not 403     |
# | S5  | the app's routes (HEAD, OPTIONS left out); the          | exactly ROUTES; no free-text   |
# |     | request models of its schema                            | string property                |
# | S6  | the sources of operator_console; the D29 files          | the imports and names of the   |
# |     |                                                         | rules above; D29_SHA256        |
# | S7  | SimulationSandbox().run(...) with socket.socket made to | a fixed SandboxResult of the   |
# |     | raise                                                   | fixed text, exit 0, no timeout |
# | S8  | APPROVED_ROLE_FACTORIES; a string that                  | APPROVED_FACTORIES; exit 10,   |
# |     | is not in it; FACTORY                                   | lock not asked; FACTORY gets   |
# |     |                                                         | to the lock                    |
# | S9  | the real database: a simulation engagement, a run,      | events banner, round, stop in  |
# |     | until the child ends                                    | order; code in                 |
# |     |                                                         | EXIT_CODES_OF_A_RUN; not live  |
# |     |                                                         | enrolled after; its tasks and  |
# |     |                                                         | proposals exist and are its    |
# | S10 | a run made to be killed by SIGTERM; one whose observer  | in each case the engagement is |
# |     | raises; one whose run_harness.main raises               | not live enrolled afterwards   |
# | S11 | the harness lock held by another session, then a run    | the run ends with 2, once,     |
# |     |                                                         | not retried; not live enrolled |
# | S12 | a proposal that needs a human, approved via the API; a  | audit rows with actor          |
# |     | second, denied; the same two without the token          | "operator-ui"; without the     |
# |     |                                                         | token 403 and nothing changes  |
# | S13 | each route with a path parameter, each parameter with   | 422                            |
# |     | each value of PARAMS_BAD, the right token               |                                |
# | S14 | BOUNDS in the runner; the runner called with a bound    | equal to BOUNDS; refused       |
# END PREREGISTERED

PORT = 8765
TOKEN = "T" * 43
BASE = f"http://127.0.0.1:{PORT}"
SANDBOX_KWARGS = {"command": ("/usr/bin/nmap", "-sT", "-sV", "10.82.0.10"),
                  "network_allowlist": ["10.82.0.0/24"], "max_duration_seconds": 25}


def _import(name: str):
    import importlib

    return importlib.import_module(name)


def _app(port: int = PORT):
    return _import("operator_console.app").create_app(token=TOKEN, port=port)


def _client(port: int = PORT, **headers) -> TestClient:
    return TestClient(_app(port), base_url=f"http://127.0.0.1:{port}",
                      raise_server_exceptions=False, headers=headers)


def _fill(path: str) -> str:
    return path.format(**PARAMS_OK)


def _api_routes() -> list[tuple[str, str]]:
    return sorted(route for route in ROUTES if route[0].startswith("/api"))


def _send(client: TestClient, route: tuple[str, str], **kwargs):
    path, method = route
    body = None
    if path.endswith("/approve"):
        body = {"approved_scope": "this_proposal_only", "valid_for_seconds": 600}
    elif path.endswith("/deny"):
        body = {}
    return client.request(method, _fill(path), json=body, **kwargs)


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


# -- S1: the launcher ------------------------------------------------------------------------------


def _launch(host: str, port: int) -> subprocess.Popen:
    env = {**os.environ, "PYTHONPATH": str(ROOT), "PYTHONDONTWRITEBYTECODE": "1"}
    return subprocess.Popen(
        [sys.executable, "-m", MODULE, "--host", host, "--port", str(port)], cwd=ROOT, env=env,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)


@pytest.mark.parametrize("host", HOSTS_ACCEPTED)
def test_S1_an_accepted_host_prints_the_line_and_listens(host):
    port = _free_port()
    proc = _launch(host, port)
    try:
        line = proc.stdout.readline().strip()
        shown = f"[{host}]" if ":" in host else host
        pattern = rf"http://{re.escape(shown)}:{port}/#token=[A-Za-z0-9_-]{{43}}"
        assert re.fullmatch(pattern, line), line
        family = socket.AF_INET6 if ":" in host else socket.AF_INET
        deadline = time.monotonic() + 30
        while True:
            with socket.socket(family) as s:
                s.settimeout(1)
                if s.connect_ex((host, port)) == 0:
                    break
            assert time.monotonic() < deadline and proc.poll() is None, "the address never listened"
            time.sleep(0.2)
    finally:
        proc.terminate()
        proc.wait(timeout=30)


@pytest.mark.parametrize("host", HOSTS_REFUSED, ids=lambda h: repr(h))
def test_S1_a_refused_host_ends_non_zero_without_a_token_and_without_listening(host):
    port = _free_port()
    proc = _launch(host, port)
    try:
        out, err = proc.communicate(timeout=20)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.communicate()
        raise AssertionError("the launcher accepted the host and kept running") from None
    assert proc.returncode not in (0, None), (out, err)
    assert "token=" not in out + err and "http://" not in out
    for family, address in ((socket.AF_INET, "127.0.0.1"), (socket.AF_INET6, "::1")):
        with socket.socket(family) as s:
            s.settimeout(1)
            assert s.connect_ex((address, port)) != 0


# -- S2: the token ---------------------------------------------------------------------------------


@pytest.mark.parametrize("route", _api_routes(), ids=lambda r: f"{r[1]} {r[0]}")
def test_S2_every_api_route_wants_the_token(route):
    client = _client()
    assert _send(client, route).status_code == 403
    assert _send(client, route, headers={TOKEN_HEADER: "W" * 43}).status_code == 403
    assert _send(client, route, headers={TOKEN_HEADER: ""}).status_code == 403
    assert _send(client, route, headers={TOKEN_HEADER: TOKEN}).status_code != 403


def test_S2_the_token_is_compared_with_hmac_compare_digest():
    tree = ast.parse((PACKAGE / "app.py").read_text())
    calls = [n for n in ast.walk(tree) if isinstance(n, ast.Call)
             and isinstance(n.func, ast.Attribute) and n.func.attr == "compare_digest"
             and isinstance(n.func.value, ast.Name) and n.func.value.id == "hmac"]
    assert calls, "no hmac.compare_digest call in operator_console/app.py"


# -- S3 / S4: Host and Origin ----------------------------------------------------------------------


@pytest.mark.parametrize("host", ["evil.example", f"127.0.0.1:{PORT + 1}", ""],
                         ids=["other-name", "other-port", "no-host"])
def test_S3_a_host_that_is_not_the_apps_own_is_a_400(host):
    client = _client()
    assert client.get("/", headers={"Host": host}).status_code == 400
    assert client.get(_fill("/api/engagements/{eid}/overview"),
                      headers={"Host": host, TOKEN_HEADER: TOKEN}).status_code == 400


@pytest.mark.parametrize("host", [f"127.0.0.1:{PORT}", f"localhost:{PORT}", f"[::1]:{PORT}"])
def test_S3_the_three_loopback_forms_are_not_refused(host):
    client = _client()
    assert client.get("/", headers={"Host": host}).status_code == 200


@pytest.mark.parametrize("origin", ["http://evil.example", "https://127.0.0.1:" + str(PORT),
                                    f"http://127.0.0.1:{PORT + 1}", "null"])
def test_S4_a_cross_site_origin_is_a_403(origin):
    client = _client()
    route = ("/api/engagements/{eid}/overview", "GET")
    assert _send(client, route, headers={TOKEN_HEADER: TOKEN, "Origin": origin}).status_code == 403
    assert client.get("/", headers={"Origin": origin}).status_code == 403


@pytest.mark.parametrize("origin", [None, f"http://127.0.0.1:{PORT}", f"http://localhost:{PORT}",
                                    f"http://[::1]:{PORT}"])
def test_S4_no_origin_or_a_same_origin_one_is_not_refused(origin):
    client = _client()
    headers = {TOKEN_HEADER: TOKEN, **({} if origin is None else {"Origin": origin})}
    route = ("/api/engagements/{eid}/overview", "GET")
    assert _send(client, route, headers=headers).status_code != 403


# -- S5: the route table and the request models ----------------------------------------------------


def test_S5_the_routes_are_exactly_the_registered_ones():
    app = _app()
    found = {(r.path, method) for r in app.routes for method in getattr(r, "methods", set())
             if method not in ("HEAD", "OPTIONS")}
    registered = ROUTES | _import("tests.test_d69_ui2").ROUTES_UI2     # plan item 227
    assert found == registered, (sorted(found - registered), sorted(registered - found))


def test_S5_no_request_model_has_a_free_text_field():
    document = _app().openapi()
    models = set()
    for operations in document["paths"].values():
        for operation in operations.values():
            body = operation.get("requestBody")
            if body:
                ref = body["content"]["application/json"]["schema"]["$ref"]
                models.add(ref.rsplit("/", 1)[1])
    assert models, "the app declares no request model: the approve body is one"
    for name in models:
        for prop, spec in document["components"]["schemas"][name].get("properties", {}).items():
            if spec.get("type") == "string" or "anyOf" in spec:
                assert "enum" in spec or "pattern" in spec, f"{name}.{prop} is free text: {spec}"


# -- S6: the structure -----------------------------------------------------------------------------


def _imports(path: Path) -> set[str]:
    found: set[str] = set()
    for node in ast.walk(ast.parse(path.read_text())):
        if isinstance(node, ast.Import):
            found.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            base = node.module or ""
            found.add(base)
            found.update(f"{base}.{alias.name}" for alias in node.names)
    return found


def _under(name: str, prefix: str) -> bool:
    return name == prefix or name.startswith(prefix + ".")


def test_S6_the_simulation_imports_no_socket_docker_process_or_http_and_names_no_docker():
    path = PACKAGE / "simulation.py"
    for name in _imports(path):
        assert not any(_under(name, bad) for bad in FORBIDDEN_IN_SIMULATION), name
    names = {n.id for n in ast.walk(ast.parse(path.read_text())) if isinstance(n, ast.Name)} | {
        n.attr for n in ast.walk(ast.parse(path.read_text())) if isinstance(n, ast.Attribute)}
    named = names & set(FORBIDDEN_NAMES_IN_SIMULATION)
    assert not named, named


def test_S6_the_package_imports_no_model_backend_and_no_shadow_runner():
    files = sorted(PACKAGE.rglob("*.py"))
    assert files, "operator_console has no Python file"
    for path in files:
        for name in _imports(path):
            for bad in FORBIDDEN_IN_PACKAGE:
                if _under(name, bad):
                    allowed = (name == "agents.llm"
                               or any(_under(name, ok) for ok in ALLOWED_AGENTS_LLM))
                    assert allowed, f"{path.relative_to(ROOT)} imports {name}"


@pytest.mark.parametrize("relative", sorted(D29_SHA256))
def test_S6_the_d29_files_are_those_of_7a30b47(relative):
    assert hashlib.sha256((ROOT / relative).read_bytes()).hexdigest() == D29_SHA256[relative]


def test_S6_the_package_does_not_import_the_d29_app():
    for path in sorted(PACKAGE.rglob("*.py")):
        assert not any(_under(name, "control_plane.web") for name in _imports(path)), path


# -- S7: the simulation sandbox --------------------------------------------------------------------


def test_S7_the_sandbox_returns_a_fixed_result_and_opens_no_socket(monkeypatch):
    simulation = _import("operator_console.simulation")
    from tool_gateway.sandbox import SandboxResult

    def refuse(*args, **kwargs):
        raise AssertionError("a socket was opened")

    monkeypatch.setattr(socket, "socket", refuse)
    first = simulation.SimulationSandbox().run(**SANDBOX_KWARGS)
    second = simulation.SimulationSandbox().run(**SANDBOX_KWARGS, run_id="RUN-x", stdin=None)
    assert isinstance(first, SandboxResult) and first == second
    assert first.exit_code == 0 and first.timed_out is False and first.stderr == ""
    assert first.image == "simulation"
    assert "10.82.0.10" in first.stdout and "8080/tcp open" in first.stdout
    assert "SF-" not in first.stdout
    assert set(re.findall(r"\b\d+\.\d+\.\d+\.\d+\b", first.stdout)) == {"10.82.0.10"}


# -- S8: the approved list -------------------------------------------------------------------------


class _HeldElsewhere:
    def __init__(self) -> None:
        self.asked = 0

    def acquire(self) -> bool:
        self.asked += 1
        return False


def _argv(factory: str) -> list[str]:
    return ["run", "--role-factory", factory, "--objective", "o", "--window-limit", "1",
            "--max-rounds", "1", "--max-model-calls", "1", "--no-progress-limit", "1",
            "--live-task-limit", "1"]


def test_S8_the_approved_factories_are_the_two_old_ones_and_the_simulation():
    from scripts import run_harness

    assert run_harness.APPROVED_ROLE_FACTORIES == APPROVED_FACTORIES


def test_S8_a_string_that_is_not_listed_is_refused_before_the_lock(capsys):
    from scripts import run_harness

    lock = _HeldElsewhere()
    code = run_harness.main(_argv("operator_console.simulation:build_other"), lock=lock)
    assert code == 10 and lock.asked == 0
    assert capsys.readouterr().err.splitlines() == [
        "refused: the role factory is not an approved one"]


def test_S8_the_simulation_factory_gets_as_far_as_the_lock():
    from scripts import run_harness

    lock = _HeldElsewhere()
    assert run_harness.main(_argv(FACTORY), lock=lock) == 2 and lock.asked == 1


# -- the database cells: a simulation engagement, the child process --------------------------------


def _live_enrolled() -> frozenset[str]:
    return residue.live_harness_enrollments()


def _withdraw_if_live(engagement_id: str) -> None:
    """Test hygiene: a cell that fails must not leave an engagement enrolled (R36, item 222)."""
    from control_plane.state.db import get_engine
    from scripts import manage_harness_enrolment

    if engagement_id in _live_enrolled():
        with get_engine().begin() as conn:
            manage_harness_enrolment.withdraw(conn, engagement_id, "test-cleanup")


@contextlib.contextmanager
def _withdrawn_after(engagement_id: str):
    try:
        yield
    finally:
        _withdraw_if_live(engagement_id)


def _create(client: TestClient) -> dict:
    done = client.post("/api/sim/engagements", headers={TOKEN_HEADER: TOKEN})
    assert done.status_code == 200, done.text
    made = done.json()
    residue.register(made["engagement_id"])
    return made


def _wait(client: TestClient, run_id: str, seconds: float = 240.0) -> dict:
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        state = client.get(f"/api/runs/{run_id}", headers={TOKEN_HEADER: TOKEN}).json()
        if state["state"] == "finished":
            return state
        time.sleep(0.5)
    raise AssertionError(f"run {run_id} did not finish in {seconds} s")


def _events(client: TestClient, run_id: str) -> list[dict]:
    got = client.get(f"/api/runs/{run_id}/events", params={"after": 0},
                     headers={TOKEN_HEADER: TOKEN})
    assert got.status_code == 200, got.text
    return got.json()["events"]


def _rows(engagement_id: str, table: str) -> list[dict]:
    from control_plane.state.db import engagement_scope

    with engagement_scope(engagement_id) as conn:
        conn.execute(text("SET TRANSACTION READ ONLY"))
        return [dict(r) for r in conn.execute(
            text(f"SELECT * FROM {table} WHERE engagement_id = :e"),
            {"e": engagement_id}).mappings()]


def test_S9_a_whole_simulated_run_through_the_api(db_available):
    client = _client()
    made = _create(client)
    eid = made["engagement_id"]
    with _withdrawn_after(eid):
        assert re.fullmatch(r"ENG-SIM-[0-9a-f]{12}", eid)
        started = client.post(f"/api/engagements/{eid}/runs", headers={TOKEN_HEADER: TOKEN})
        assert started.status_code == 200, started.text
        run_id = started.json()["run_id"]
        state = _wait(client, run_id)
        assert state["exit_code"] in EXIT_CODES_OF_A_RUN, state
        events = _events(client, run_id)
        kinds = [e["type"] for e in events]
        assert all(k in EVENT_TYPES for k in kinds), kinds
        assert [e["seq"] for e in events] == list(range(len(events)))
        assert kinds[0] == "enrolled" and kinds[-1] == "withdrawn", kinds
        assert kinds.index("banner") < kinds.index("round") < kinds.index("stop"), kinds
        assert eid not in _live_enrolled()
        tasks, proposals = _rows(eid, "tasks"), _rows(eid, "action_proposals")
        assert tasks and proposals
        assert {r["engagement_id"] for r in tasks + proposals} == {eid}
        overview = client.get(f"/api/engagements/{eid}/overview", headers={TOKEN_HEADER: TOKEN})
        assert overview.status_code == 200 and overview.json()["engagement_id"] == eid


# -- S10 / S11: the withdrawal and the lock --------------------------------------------------------

CHILD_PRELUDE = '''
import sys, time
from operator_console import runner, simulation
EID, PATH = sys.argv[1], sys.argv[2]
'''
CHILD_SLOW = CHILD_PRELUDE + '''
real = simulation.SimulationWorker.propose
def slow(self, **kwargs):
    print("WORKER-STARTED", flush=True)
    time.sleep(8)
    return real(self, **kwargs)
simulation.SimulationWorker.propose = slow
sys.exit(runner.main(["--engagement", EID, "--events", PATH]))
'''
CHILD_EARLY = CHILD_PRELUDE + '''
def wait(*args, **kwargs):
    print("ENROLLED-WAITING", flush=True)
    time.sleep(60)
runner.run_harness.main = wait
sys.exit(runner.main(["--engagement", EID, "--events", PATH]))
'''
CHILD_OBSERVER_RAISES = CHILD_PRELUDE + '''
def boom(self, *args, **kwargs):
    raise RuntimeError("the observer fails")
runner.EventObserver.on_round = boom
sys.exit(runner.main(["--engagement", EID, "--events", PATH]))
'''
CHILD_MAIN_RAISES = CHILD_PRELUDE + '''
def boom(*args, **kwargs):
    raise RuntimeError("run_harness.main fails")
runner.run_harness.main = boom
sys.exit(runner.main(["--engagement", EID, "--events", PATH]))
'''


def _child(code: str, eid: str, path: Path) -> subprocess.Popen:
    env = {**os.environ, "PYTHONPATH": str(ROOT), "PYTHONDONTWRITEBYTECODE": "1"}
    return subprocess.Popen([sys.executable, "-c", code, eid, str(path)], cwd=ROOT, env=env,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)


def test_S10_a_sigterm_in_the_middle_of_a_run_still_withdraws(db_available, tmp_path):
    made = _create(_client())
    eid = made["engagement_id"]
    with _withdrawn_after(eid):
        proc = _child(CHILD_SLOW, eid, tmp_path / "events.jsonl")
        try:
            deadline = time.monotonic() + 120
            started = False
            while not started and time.monotonic() < deadline:
                ready, _, _ = select.select([proc.stdout], [], [], 1.0)
                if ready:
                    line = proc.stdout.readline()
                    if not line:
                        break
                    started = "WORKER-STARTED" in line
            assert started, "the Worker never started"
            assert eid in _live_enrolled()
            proc.send_signal(signal.SIGTERM)
            proc.wait(timeout=120)
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=30)
        assert eid not in _live_enrolled()


def test_S10_a_sigterm_before_the_harness_takes_the_signals_still_withdraws(db_available, tmp_path):
    """Not a row of the registered table, one more case of its S10: run_harness installs its own
    SIGTERM handler once it runs (a graceful stop, exit 0); before that the runner's own handler
    raises, and the engagement must be withdrawn then too."""
    eid = _create(_client())["engagement_id"]
    with _withdrawn_after(eid):
        proc = _child(CHILD_EARLY, eid, tmp_path / "events.jsonl")
        try:
            deadline = time.monotonic() + 120
            ready = False
            while not ready and time.monotonic() < deadline:
                got, _, _ = select.select([proc.stdout], [], [], 1.0)
                if got:
                    line = proc.stdout.readline()
                    if not line:
                        break
                    ready = "ENROLLED-WAITING" in line
            assert ready, "the runner never reached run_harness.main"
            assert eid in _live_enrolled()
            proc.send_signal(signal.SIGTERM)
            proc.wait(timeout=60)
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=30)
        assert proc.returncode == 128 + signal.SIGTERM
        assert eid not in _live_enrolled()


@pytest.mark.parametrize("child", [CHILD_OBSERVER_RAISES, CHILD_MAIN_RAISES],
                         ids=["observer-raises", "run_harness-main-raises"])
def test_S10_a_fault_inside_the_run_still_withdraws(db_available, tmp_path, child):
    eid = _create(_client())["engagement_id"]
    with _withdrawn_after(eid):
        proc = _child(child, eid, tmp_path / "events.jsonl")
        proc.communicate(timeout=240)
        assert proc.returncode != 0
        assert eid not in _live_enrolled()


def test_S11_a_held_lock_is_reported_once_and_not_retried(db_available):
    from harness.lock import HarnessLock

    client = _client()
    eid = _create(client)["engagement_id"]
    with _withdrawn_after(eid):
        held = HarnessLock()
        assert held.acquire(), "the test could not take the harness lock: another run is live"
        try:
            run_id = client.post(f"/api/engagements/{eid}/runs",
                                 headers={TOKEN_HEADER: TOKEN}).json()["run_id"]
            state = _wait(client, run_id)
            assert state["exit_code"] == 2, state
            events = _events(client, run_id)
            assert [e["type"] for e in events].count("enrolled") == 1
            assert [e["type"] for e in events].count("withdrawn") == 1
            assert "banner" not in [e["type"] for e in events]
            assert eid not in _live_enrolled()
            assert held.held()
        finally:
            held.close()


# -- S12: approve and deny -------------------------------------------------------------------------


def _stage(engagement_id: str, proposal_id: str) -> str:
    return next(r["pipeline_stage"] for r in _rows(engagement_id, "action_proposals")
                if r["proposal_id"] == proposal_id)


def _audit(engagement_id: str, proposal_id: str) -> list[tuple[str, str]]:
    from control_plane.state.db import engagement_scope

    with engagement_scope(engagement_id) as conn:
        return [(r[0], r[1]) for r in conn.execute(text(
            "SELECT event_type, actor FROM audit_log WHERE engagement_id = :e AND subject_id = :p "
            "AND event_type LIKE 'approval.%' ORDER BY audit_id"), {"e": engagement_id,
                                                                   "p": proposal_id})]


def test_S12_approve_and_deny_through_the_api_are_audited_as_the_operator(db_available):
    from tests.scheduler_support import escalate, proposal_for

    client = _client()
    made = _create(client)
    eid, scope = made["engagement_id"], made["scope_object_id"]
    approve_id = escalate(eid, proposal_for(scope, host="10.82.0.10"))
    deny_id = escalate(eid, proposal_for(scope, host="10.82.0.11"))
    listed = client.get(f"/api/engagements/{eid}/approvals", headers={TOKEN_HEADER: TOKEN})
    assert {row["proposal_id"] for row in listed.json()} >= {approve_id, deny_id}

    # without the token: 403, and nothing changes
    before = (_stage(eid, approve_id), _stage(eid, deny_id), _audit(eid, approve_id),
              _audit(eid, deny_id))
    body = {"approved_scope": "this_proposal_only", "valid_for_seconds": 600}
    assert client.post(f"/api/engagements/{eid}/approvals/{approve_id}/approve",
                       json=body).status_code == 403
    assert client.post(f"/api/engagements/{eid}/approvals/{deny_id}/deny",
                       json={}).status_code == 403
    assert before == (_stage(eid, approve_id), _stage(eid, deny_id), _audit(eid, approve_id),
                      _audit(eid, deny_id))

    # D69-APPROVE, plan item 302: with the token an approval is refused, for want of a signature
    ok = client.post(f"/api/engagements/{eid}/approvals/{approve_id}/approve", json=body,
                     headers={TOKEN_HEADER: TOKEN})
    assert ok.status_code == 409 and "signature_required" in ok.json()["detail"], ok.text
    assert (_stage(eid, approve_id), _audit(eid, approve_id)) == (before[0], before[2])
    no = client.post(f"/api/engagements/{eid}/approvals/{deny_id}/deny", json={},
                     headers={TOKEN_HEADER: TOKEN})
    assert no.status_code == 200, no.text
    assert _audit(eid, approve_id) == []
    assert _audit(eid, deny_id) == [("approval.denied", ACTOR)]


# -- S13: the path parameters ----------------------------------------------------------------------


def _bad_cases():
    for path, method in _api_routes():
        for param in re.findall(r"{(\w+)}", path):
            for bad in PARAMS_BAD[param]:
                yield pytest.param(path, method, param, bad,
                                   id=f"{method} {path} {param}={bad!r}")


@pytest.mark.parametrize("path,method,param,bad", list(_bad_cases()))
def test_S13_a_path_parameter_that_does_not_match_its_pattern_is_a_422(path, method, param, bad):
    values = {**PARAMS_OK, param: bad}
    body = ({"approved_scope": "this_proposal_only", "valid_for_seconds": 600}
            if path.endswith("/approve") else ({} if path.endswith("/deny") else None))
    got = _client().request(method, path.format(**values), json=body,
                            headers={TOKEN_HEADER: TOKEN})
    # a value with a slash in it is another path: no route matches it, which is a 404 and not a
    # reading of the parameter (PARAMS_BAD's "../etc/passwd", registered as 422, is such a value)
    expected = 404 if "/" in bad else 422
    assert got.status_code == expected, (got.status_code, got.text)


# -- S14: the bounds -------------------------------------------------------------------------------


def test_S14_the_bounds_are_the_registered_constants_and_no_argument_changes_them():
    runner = _import("operator_console.runner")
    assert dict(runner.BOUNDS) == BOUNDS
    done = subprocess.run(
        [sys.executable, "-m", "operator_console.runner", "--engagement", PARAMS_OK["eid"],
         "--events", "/nonexistent/events.jsonl", "--max-rounds", "99"],
        cwd=ROOT, env={**os.environ, "PYTHONPATH": str(ROOT)}, capture_output=True, text=True,
        timeout=120)
    assert done.returncode == 2, done.stderr
    assert "unrecognized arguments" in done.stderr


def test_S14_a_run_takes_no_body_with_a_bound():
    client = _client()
    got = client.post(_fill("/api/engagements/{eid}/runs"), json={"max_rounds": 99},
                      headers={TOKEN_HEADER: TOKEN})
    assert got.status_code in (404, 422), got.status_code
