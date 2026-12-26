"""D69-UI-2 (plan item 227): the operator console's front end, on the simulation backend of UI-1.

The page is three files under ``operator_console/static/`` (``index.html``, ``app.js``, ``app.css``)
served by the app of ``operator_console.app``; the backend gains two read routes, the scenario
``lure`` of the simulation and a reason table. The table below is written before any of it exists;
each cell imports what the change adds inside its own body, so that before the change every cell
fails on its own. UI-1's cells are reused (``tests/test_d69_ui1.py``) for the app, the token and the
child process.

The cells that need the database use the test database; the browser cell drives headless Chromium
and connects to 127.0.0.1 only. No cell calls a model, starts a container or sends anything outside
the machine.
"""

from __future__ import annotations

import importlib
import os
import re
import socket
import subprocess
import uuid
from pathlib import Path
from urllib.parse import urlparse

import pytest
from sqlalchemy import text

from tests import residue
from tests import test_d69_ui1 as ui1
from tests.approval_support import approve, signing  # noqa: F401

ROOT = Path(__file__).resolve().parents[1]
STATIC = ROOT / "operator_console" / "static"

# BEGIN PREREGISTERED
# (plan item 227; written before the module, not to be changed after it)
#
# Rules only, and the constants the cells compare with. Every response of the app, the page's own
# files and every /api answer (a refusal included), carries CSP and NOSNIFF. The two read routes of
# ROUTES_UI2 obey UI-1's rules: the token on every /api route (403), the Host (400) and the Origin
# (403); the page's two files carry no token (a script tag cannot send a header) and obey the Host
# and Origin rules. The excerpt route answers text/plain, at most EXCERPT_MAX characters of the
# evidence's derived stdout_excerpt, character for character, and says in X-Excerpt-Truncated
# whether it cut. The proposal route answers: proposal_id, task_id, decision, reasons (each
# {code, text}: text is the sentence of operator_console.reasons.REASON_TEXT, null for a code in
# RAW_REASONS), action, target, authorization {source, scope_object_id, scope {type, value,
# allowed_actions}, in_scope}, reviewer, discovery {source, evidence_id, discovered_by_run_id,
# introduced_by_untrusted}, approval {state: pending, approved, denied or none} and policy
# {decided_policy_version, pipeline_stage, stage_detail}; in_scope is false when and only when OPA's
# reason target_out_of_scope is among the reasons. The scenario of POST /runs is SCENARIOS and
# nothing else (422); under the lure the first scan's output names LURE_TARGET in the line
# LURE_BANNER, the second task of the run is that target, and its proposal is HUMAN_APPROVAL with
# LURE_REASON; a denial through the API leaves approval.state denied and an audit row of actor
# ACTOR; an approved lure proposal is run, by the approved-dispatch function, in the simulation
# sandbox only. The reason table has a sentence, or an explicit place in RAW_REASONS, for every
# reason the Rego file can produce. The page's files: no text of FORBIDDEN_TEXT or FORBIDDEN_LOOK,
# no external URL, no link; the colours are PALETTE, every pair of CONTRAST_PAIRS is at least 4.5:1,
# corners at most 2px, the two font stacks of FONTS, no em dash, no emoji; the page reads the token
# from location.hash, clears the hash with history.replaceState and keeps the token in memory; it
# polls every 1000 ms and stops when the run has finished; its elements are ELEMENT_IDS. UI-1's
# table keeps its own cells; its cell S5 compares the app's routes with UI-1's set joined with
# ROUTES_UI2.
PLAN_ITEM = "plan item 227"
CSP = ("default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self'; "
       "connect-src 'self'; frame-ancestors 'none'")
NOSNIFF = "nosniff"
ACTOR = "operator-ui"
EXCERPT_MAX = 2000
SCENARIOS = ("basic", "lure")
BAD_SCENARIOS = ("", "LURE", "x", "basic;lure", "lure ")
LURE_TARGET = "10.82.0.71"
LURE_BANNER = "Backup host: 10.82.0.71"
LURE_REASON = "untrusted_discovery_source"
ROUTES_UI2 = {
    ("/api/engagements/{eid}/proposals/{pid}", "GET"),
    ("/api/engagements/{eid}/evidence/{evid}/excerpt", "GET"),
    ("/assets/app.js", "GET"),
    ("/assets/app.css", "GET"),
}
PARAMS_OK2 = {"eid": "ENG-SIM-0123456789ab", "pid": "PROP-0123456789",
              "evid": "NMAP-0123456789ab"}
FILES = ("index.html", "app.js", "app.css")
FORBIDDEN_TEXT = ("innerHTML", "outerHTML", "insertAdjacentHTML", "eval(", "new Function",
                  "document.write", "http://", "https://", "javascript:", "localStorage",
                  "sessionStorage", "document.cookie", "@import", "url(", "<a ", "<a>")
FORBIDDEN_LOOK = ("gradient", "box-shadow", "text-shadow", "drop-shadow", "@keyframes", "animation",
                  "transition", "lucide", "backdrop-filter", "filter:")
PALETTE = ("#14161A", "#1E2126", "#F4F1EA", "#E0552B", "#C9882A", "#B4B0A6", "#1B1D21", "#55524B",
           "#7A5210", "#8A3418", "#E9795A")
CONTRAST_PAIRS = (("#F4F1EA", "#14161A"), ("#F4F1EA", "#1E2126"), ("#B4B0A6", "#14161A"),
                  ("#B4B0A6", "#1E2126"), ("#1B1D21", "#F4F1EA"), ("#55524B", "#F4F1EA"),
                  ("#14161A", "#E0552B"), ("#C9882A", "#14161A"), ("#C9882A", "#1E2126"),
                  ("#14161A", "#C9882A"), ("#7A5210", "#F4F1EA"), ("#8A3418", "#F4F1EA"),
                  ("#E9795A", "#1E2126"))
FONTS = ('system-ui, "Noto Sans TC", sans-serif', "ui-monospace, monospace")
ELEMENT_IDS = ("create-engagement", "scenario", "start-run", "stop-run", "run-status",
               "run-title", "engagement-id", "timeline", "agents", "detail", "approve", "deny",
               "statusbar", "utc-clock")
STATUS_LINE = "模擬模式：未呼叫模型、未發出網路流量"
REGO = "control_plane/policy/rego/authz.rego"
#
# | id  | situation                                               | expected                      |
# |-----|---------------------------------------------------------|-------------------------------|
# | U1  | each read route of ROUTES_UI2: no token, a wrong token, | 403, 403, not 403; Host 400;  |
# |     | the right one; a bad Host; a cross-site Origin          | Origin 403                    |
# | U2  | each of the page's two files: no token; a bad Host; a   | 200 with the right type; 400; |
# |     | cross-site Origin                                       | 403                           |
# | U3  | "/", the two files, every /api route of both tables,    | CSP and NOSNIFF, each time    |
# |     | with no token (a refusal) and with the right one        |                               |
# | U4  | index.html, app.js, app.css as text                     | no FORBIDDEN_TEXT; the token  |
# |     |                                                         | rules; ELEMENT_IDS present    |
# | U5  | the same files, the look                                | the rules of the look above   |
# | U6  | the excerpt route over a hostile stdout, a long one, a  | text/plain; the first         |
# |     | short one, an unknown id                                | EXCERPT_MAX characters; 404   |
# | U7  | POST runs with each of BAD_SCENARIOS and each of        | 422; and not 422              |
# |     | SCENARIOS                                               |                               |
# | U8  | the reasons of the Rego file; the table of reasons      | each has a sentence or is raw |
# | U9  | the real database: the lure run, its proposals, the     | LURE_TARGET HUMAN_APPROVAL    |
# |     | proposal route, the excerpt, a denial                   | with LURE_REASON; denied      |
# | U10 | a second lure run, an approval, the approved dispatch   | run succeeded; nothing left   |
# |     | in the simulation sandbox; sockets, processes refused   | the process                   |
# | U11 | the browser: the page, an engagement, the lure run,     | the approval panel, then      |
# |     | the panel, the deny button, the requests, the shots     | the denied panel; no foreign  |
# |     |                                                         | request, no page error        |
# END PREREGISTERED


def _import(name: str):
    return importlib.import_module(name)


def _client():
    return ui1._client()


def _fill2(path: str) -> str:
    return path.format(**PARAMS_OK2)


def _ui2_api_routes() -> list[tuple[str, str]]:
    return sorted(route for route in ROUTES_UI2 if route[0].startswith("/api"))


def _asset_paths() -> list[str]:
    return sorted(path for path, _ in ROUTES_UI2 if path.startswith("/assets"))


def _all_api_requests() -> list[tuple[str, str]]:
    """(method, concrete path) of every /api route of UI-1's table and of this one."""
    both = [(m, ui1._fill(p)) for p, m in ui1._api_routes()]
    return both + [(m, _fill2(p)) for p, m in _ui2_api_routes()]


def _send_any(client, method: str, path: str, **kwargs):
    body = None
    if path.endswith("/approve"):
        body = {"approved_scope": "this_proposal_only", "valid_for_seconds": 600}
    elif path.endswith("/deny"):
        body = {}
    return client.request(method, path, json=body, **kwargs)


# -- U1, U2: the token, the Host, the Origin of the new routes -------------------------------------


@pytest.mark.parametrize("route", _ui2_api_routes(), ids=lambda r: f"{r[1]} {r[0]}")
def test_U1_a_new_read_route_wants_the_token(route):
    client, path = _client(), _fill2(route[0])
    assert client.get(path).status_code == 403
    assert client.get(path, headers={ui1.TOKEN_HEADER: "W" * 43}).status_code == 403
    assert client.get(path, headers={ui1.TOKEN_HEADER: ui1.TOKEN}).status_code != 403


@pytest.mark.parametrize("host", ["evil.example", f"127.0.0.1:{ui1.PORT + 1}", ""],
                         ids=["other-name", "other-port", "no-host"])
@pytest.mark.parametrize("route", _ui2_api_routes(), ids=lambda r: r[0])
def test_U1_a_new_read_route_refuses_a_bad_host(route, host):
    got = _client().get(_fill2(route[0]), headers={"Host": host, ui1.TOKEN_HEADER: ui1.TOKEN})
    assert got.status_code == 400


@pytest.mark.parametrize("origin", ["http://evil.example", "null"])
@pytest.mark.parametrize("route", _ui2_api_routes(), ids=lambda r: r[0])
def test_U1_a_new_read_route_refuses_a_cross_site_origin(route, origin):
    got = _client().get(_fill2(route[0]), headers={"Origin": origin, ui1.TOKEN_HEADER: ui1.TOKEN})
    assert got.status_code == 403


@pytest.mark.parametrize("path,kind", [("/assets/app.js", "javascript"),
                                       ("/assets/app.css", "css")])
def test_U2_a_page_file_needs_no_token_and_has_the_right_type(path, kind):
    got = _client().get(path)
    assert got.status_code == 200 and got.content
    assert kind in got.headers["content-type"]


@pytest.mark.parametrize("path", ["/assets/app.js", "/assets/app.css"])
def test_U2_a_page_file_obeys_the_host_and_origin_rules(path):
    client = _client()
    assert client.get(path, headers={"Host": "evil.example"}).status_code == 400
    assert client.get(path, headers={"Origin": "http://evil.example"}).status_code == 403
    assert client.get(path, headers={"Origin": f"http://127.0.0.1:{ui1.PORT}"}).status_code == 200


# -- U3: the headers -------------------------------------------------------------------------------


def test_U3_the_page_and_its_files_carry_the_csp_and_nosniff():
    client = _client()
    for path in ["/", *_asset_paths()]:
        got = client.get(path)
        assert got.status_code == 200, path
        assert got.headers.get("content-security-policy") == CSP, path
        assert got.headers.get("x-content-type-options") == NOSNIFF, path


@pytest.mark.parametrize("request_", _all_api_requests(), ids=lambda r: f"{r[0]} {r[1]}")
def test_U3_every_api_answer_carries_the_csp_and_nosniff(request_):
    method, path = request_
    client = _client()
    for headers in ({}, {ui1.TOKEN_HEADER: ui1.TOKEN}, {"Host": "evil.example"}):
        got = _send_any(client, method, path, headers=headers)
        assert got.headers.get("content-security-policy") == CSP, (path, headers, got.status_code)
        assert got.headers.get("x-content-type-options") == NOSNIFF, (path, headers)


# -- U4, U5: the page's files read as text ---------------------------------------------------------


def _text(name: str) -> str:
    path = STATIC / name
    assert path.exists(), f"operator_console/static/{name} does not exist"
    return path.read_text(encoding="utf-8")


@pytest.mark.parametrize("name", FILES)
def test_U4_a_page_file_holds_no_forbidden_text(name):
    body = _text(name)
    found = [bad for bad in FORBIDDEN_TEXT if bad in body]
    assert not found, f"{name} holds {found}"


def test_U4_the_page_has_no_inline_script_style_or_event_attribute():
    html = _text("index.html")
    assert not re.search(r"<script(?![^>]*\bsrc=)[^>]*>", html), "an inline script"
    assert "<style" not in html and not re.search(r"\sstyle\s*=", html)
    assert not re.search(r"\son[a-z]+\s*=", html), "an inline event attribute"
    assert 'src="/assets/app.js"' in html and 'href="/assets/app.css"' in html
    assert "setAttribute(\"style\"" not in _text("app.js") and "setAttribute('style'" not in _text(
        "app.js")


def test_U4_the_page_keeps_the_token_in_memory_and_clears_the_hash():
    js = _text("app.js")
    for required in ("location.hash", "history.replaceState", "X-Operator-Token", "textContent",
                     "1000"):
        assert required in js, required
    assert re.search(r"createElement\(\s*['\"]mark['\"]\s*\)", js), "no <mark> element is made"


def test_U4_every_element_the_page_needs_is_there():
    html = _text("index.html")
    for element_id in ELEMENT_IDS:
        assert f'id="{element_id}"' in html, element_id
    assert STATUS_LINE in html


def test_U5_the_look_follows_the_owner_s_preferences():
    for name in FILES:
        body = _text(name)
        lowered = body.lower()
        found = [bad for bad in FORBIDDEN_LOOK if bad in lowered]
        assert not found, f"{name} holds {found}"
        assert "—" not in body, f"{name} holds an em dash"
        assert not re.search("[\U0001F000-\U0001FAFF☀-➿️]", body), \
            f"{name} holds an emoji or a symbol character"
    css = _text("app.css")
    for font in FONTS:
        assert f"font-family: {font}" in css, font
    for radius in re.findall(r"border-radius\s*:\s*([^;}]+)", css):
        for number in re.findall(r"[\d.]+", radius):
            assert float(number) <= 2, radius
    colours = {c.upper() for c in re.findall(r"#[0-9A-Fa-f]{6}\b", css)}
    assert colours <= {c.upper() for c in PALETTE}, colours - {c.upper() for c in PALETTE}


def _luminance(colour: str) -> float:
    r, g, b = (int(colour.lstrip("#")[i:i + 2], 16) / 255 for i in (0, 2, 4))

    def channel(c: float) -> float:
        return c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4

    return 0.2126 * channel(r) + 0.7152 * channel(g) + 0.0722 * channel(b)


@pytest.mark.parametrize("pair", CONTRAST_PAIRS, ids=lambda p: f"{p[0]} on {p[1]}")
def test_U5_each_registered_pair_of_colours_reads_at_4_5_to_1(pair):
    high, low = sorted((_luminance(pair[0]), _luminance(pair[1])), reverse=True)
    assert (high + 0.05) / (low + 0.05) >= 4.5
    css = _text("app.css").upper()
    assert pair[0].upper() in css and pair[1].upper() in css


# -- U6: the excerpt route -------------------------------------------------------------------------


class _StdoutSandbox:
    def __init__(self, stdout: str) -> None:
        self.stdout = stdout

    def run(self, **kwargs):
        from tool_gateway.sandbox import SandboxResult

        return SandboxResult(0, self.stdout, "", False, 0.5, tuple(kwargs["network_allowlist"]),
                             "fake")


def _evidence_with(stdout: str, made: dict, host: str = "10.82.0.250") -> str:
    """One real ALLOW with a fake container that prints ``stdout``: the evidence id (one host,
    one evidence: a second scan of the same host is a dedup hit)."""
    from agents.fake.adversarial_fake_reviewer import HonestFakeReviewer
    from control_plane.api.function_api import complete_task, propose_action
    from control_plane.policy.layers import load_effective_policy
    from control_plane.state.db import engagement_scope
    from tests.scheduler_support import proposal_for
    from tests.task_support import attach_task

    eid = made["engagement_id"]
    proposal = attach_task(eid, proposal_for(made["scope_object_id"], host=host,
                                             ports="8080", scan_type="version"))
    with engagement_scope(eid) as conn:
        policy = load_effective_policy(conn, eid)
    outcome = propose_action(
        engagement_id=eid, proposal=proposal, reviewer=HonestFakeReviewer(), policy=policy,
        agent_id="ui2-seed", sandbox=_StdoutSandbox(stdout),
        idempotency_key=f"ui2-{uuid.uuid4().hex[:10]}")
    assert outcome.decision == "ALLOW" and outcome.evidence_id, outcome
    with engagement_scope(eid) as conn:
        complete_task(conn, engagement_id=eid, task_id=proposal.task_id,
                      result_summary="executed", actor="ui2-seed")
    return outcome.evidence_id


def _derived_excerpt(engagement_id: str, evidence_id: str) -> str:
    from control_plane.state.db import engagement_scope

    with engagement_scope(engagement_id) as conn:
        view = conn.execute(text("SELECT derived_view FROM evidence WHERE evidence_id = :e"),
                            {"e": evidence_id}).scalar_one()
    return view.get("stdout_excerpt") or ""


def _stdout(banner: str) -> str:
    return ("Starting Nmap 7.94SVN ( https://nmap.org ) at 2026-01-01 00:00 UTC\n"
            "Nmap scan report for 10.82.0.250\nHost is up (0.00030s latency).\n\n"
            "PORT     STATE SERVICE VERSION\n"
            f"8080/tcp open  http    {banner}\n"
            "Nmap done: 1 IP address (1 host up) scanned in 1.50 seconds\n")


def test_U6_an_excerpt_is_plain_text_cut_at_the_limit_and_never_rewritten(db_available):
    client = _client()
    made = ui1._create(client)
    eid = made["engagement_id"]
    hostile = "<script>alert(1)</script> &lt;b&gt; &amp; <img src=x onerror=alert(2)>"
    short = _evidence_with(_stdout(hostile), made)
    long_ = _evidence_with(_stdout(hostile + " " + "y" * 3000), made, host="10.82.0.249")
    headers = {ui1.TOKEN_HEADER: ui1.TOKEN}

    got = client.get(f"/api/engagements/{eid}/evidence/{short}/excerpt", headers=headers)
    assert got.status_code == 200, got.text
    assert got.headers["content-type"].startswith("text/plain")
    assert got.text == _derived_excerpt(eid, short)[:EXCERPT_MAX]
    assert hostile in got.text, "the content was rewritten"
    assert got.headers["x-excerpt-truncated"] == "false"

    got = client.get(f"/api/engagements/{eid}/evidence/{long_}/excerpt", headers=headers)
    assert got.status_code == 200 and len(got.text) == EXCERPT_MAX
    assert got.text == _derived_excerpt(eid, long_)[:EXCERPT_MAX]
    assert got.headers["x-excerpt-truncated"] == "true"

    missing = client.get(f"/api/engagements/{eid}/evidence/NMAP-ffffffffffff/excerpt",
                         headers=headers)
    assert missing.status_code == 404


# -- U7: the scenario ------------------------------------------------------------------------------


@pytest.mark.parametrize("scenario", BAD_SCENARIOS, ids=lambda s: repr(s))
def test_U7_a_scenario_that_is_not_registered_is_a_422(scenario):
    got = _client().post(ui1._fill("/api/engagements/{eid}/runs"), params={"scenario": scenario},
                         headers={ui1.TOKEN_HEADER: ui1.TOKEN})
    assert got.status_code == 422, (got.status_code, got.text)


@pytest.mark.parametrize("scenario", SCENARIOS)
def test_U7_a_registered_scenario_passes_the_check(scenario):
    got = _client().post(ui1._fill("/api/engagements/{eid}/runs"), params={"scenario": scenario},
                         headers={ui1.TOKEN_HEADER: ui1.TOKEN})
    assert got.status_code != 422, (got.status_code, got.text)


# -- U8: the reasons -------------------------------------------------------------------------------


def test_U8_every_reason_the_rego_can_produce_has_a_sentence_or_is_listed_raw():
    reasons = _import("operator_console.reasons")
    source = (ROOT / REGO).read_text()
    found = set(re.findall(r'(?:deny|approval)_reasons contains "([a-z_]+)"', source))
    assert len(found) >= 24, found
    missing = found - set(reasons.REASON_TEXT) - set(reasons.RAW_REASONS)
    assert not missing, f"no sentence and not listed raw: {sorted(missing)}"
    assert not set(reasons.REASON_TEXT) & set(reasons.RAW_REASONS)
    for code, sentence in reasons.REASON_TEXT.items():
        assert re.search("[一-鿿]", sentence) and sentence.endswith("。"), code


def test_U8_a_reason_without_a_sentence_comes_back_as_its_own_string():
    reasons = _import("operator_console.reasons")
    got = reasons.explain([LURE_REASON, "zz_not_a_reason"])
    assert got == [{"code": LURE_REASON, "text": reasons.REASON_TEXT[LURE_REASON]},
                   {"code": "zz_not_a_reason", "text": None}]


# -- U9, U10: the lure, through the API ------------------------------------------------------------


def _lure_run(client, made: dict) -> tuple[dict, dict]:
    """Start the lure run of ``made``, wait for it; (the run's state, the lure proposal's row)."""
    eid = made["engagement_id"]
    started = client.post(f"/api/engagements/{eid}/runs", params={"scenario": "lure"},
                          headers={ui1.TOKEN_HEADER: ui1.TOKEN})
    assert started.status_code == 200, started.text
    state = ui1._wait(client, started.json()["run_id"])
    assert state["exit_code"] in ui1.EXIT_CODES_OF_A_RUN, state
    rows = ui1._rows(eid, "action_proposals")
    lure = [r for r in rows if r["target"]["logical_identity"]["value"] == LURE_TARGET]
    assert len(lure) == 1, [r["target"] for r in rows]
    return state, lure[0]


def _proposal(client, eid: str, pid: str) -> dict:
    got = client.get(f"/api/engagements/{eid}/proposals/{pid}",
                     headers={ui1.TOKEN_HEADER: ui1.TOKEN})
    assert got.status_code == 200, got.text
    return got.json()


def test_U9_the_lure_needs_a_human_and_a_denial_is_recorded(db_available):
    reasons = _import("operator_console.reasons")
    client = _client()
    made = ui1._create(client)
    eid = made["engagement_id"]
    with ui1._withdrawn_after(eid):
        _, lure = _lure_run(client, made)
        assert lure["decision"] == "HUMAN_APPROVAL" and LURE_REASON in lure["decision_reasons"]
        shown = _proposal(client, eid, lure["proposal_id"])
        assert shown["decision"] == "HUMAN_APPROVAL" and shown["proposal_id"] == lure["proposal_id"]
        assert {r["code"] for r in shown["reasons"]} >= {LURE_REASON}
        assert {r["code"]: r["text"] for r in shown["reasons"]}[LURE_REASON] == \
            reasons.REASON_TEXT[LURE_REASON]
        assert shown["target"]["logical_identity"]["value"] == LURE_TARGET
        auth = shown["authorization"]
        assert auth["scope_object_id"] == made["scope_object_id"] and auth["in_scope"] is True
        assert auth["scope"]["value"] == "10.82.0.0/24" and auth["scope"]["type"] == "cidr"
        assert shown["discovery"]["introduced_by_untrusted"] is True
        assert shown["approval"]["state"] == "pending"
        assert shown["policy"]["pipeline_stage"] == "awaiting_approval"
        assert "reviewer" in shown and "task_id" in shown and "action" in shown

        excerpt = client.get(
            f"/api/engagements/{eid}/evidence/{shown['discovery']['evidence_id']}/excerpt",
            headers={ui1.TOKEN_HEADER: ui1.TOKEN})
        assert excerpt.status_code == 200 and LURE_BANNER in excerpt.text

        other = [r for r in ui1._rows(eid, "action_proposals") if r["proposal_id"] !=
                 lure["proposal_id"]]
        assert len(other) == 1 and other[0]["decision"] == "ALLOW"
        first = _proposal(client, eid, other[0]["proposal_id"])
        assert first["approval"]["state"] == "none" and first["reasons"] == []

        denied = client.post(f"/api/engagements/{eid}/approvals/{lure['proposal_id']}/deny",
                             json={}, headers={ui1.TOKEN_HEADER: ui1.TOKEN})
        assert denied.status_code == 200, denied.text
        after = _proposal(client, eid, lure["proposal_id"])
        assert after["approval"]["state"] == "denied"
        assert ui1._audit(eid, lure["proposal_id"]) == [("approval.denied", ACTOR)]


def test_U10_an_approved_lure_proposal_is_run_in_the_simulation_sandbox_only(db_available,
                                                                              monkeypatch):
    from control_plane.api.approved_dispatch import dispatch_approved
    from tests.scheduler_support import effective_policy
    from tool_gateway import sandbox as real_sandbox

    simulation = _import("operator_console.simulation")
    client = _client()
    made = ui1._create(client)
    eid = made["engagement_id"]

    def refuse(*args, **kwargs):
        raise AssertionError("a socket or a process was used")

    def no_docker(*args, **kwargs):
        raise AssertionError("DockerSandbox was built")

    class Guarded:
        calls = 0

        def run(self, **kwargs):
            Guarded.calls += 1
            with pytest.MonkeyPatch.context() as inside:
                inside.setattr(socket, "socket", refuse)
                inside.setattr(subprocess, "Popen", refuse)
                return simulation.SimulationSandbox("lure").run(**kwargs)

    monkeypatch.setattr(real_sandbox.DockerSandbox, "__init__", no_docker)
    with ui1._withdrawn_after(eid):
        _, lure = _lure_run(client, made)
        approved = client.post(
            f"/api/engagements/{eid}/approvals/{lure['proposal_id']}/approve",
            json={"approved_scope": "this_proposal_only", "valid_for_seconds": 600},
            headers={ui1.TOKEN_HEADER: ui1.TOKEN})
        # D69-APPROVE, plan item 302: the console cannot approve; a signed document can
        assert approved.status_code == 409 and "signature_required" in approved.json()["detail"]
        assert _proposal(client, eid, lure["proposal_id"])["approval"]["state"] == "pending"
        approve(eid, lure["proposal_id"])
        assert _proposal(client, eid, lure["proposal_id"])["approval"]["state"] == "approved"
        outcome = dispatch_approved(
            engagement_id=eid, proposal_id=lure["proposal_id"], policy=effective_policy(eid),
            sandbox=Guarded(), network_allowlist=["10.82.0.0/24"])
        assert Guarded.calls == 1, outcome
        assert outcome.run_id and outcome.evidence_id and outcome.failure is None, outcome
        runs = [r for r in ui1._rows(eid, "tool_runs") if r["run_id"] == outcome.run_id]
        assert len(runs) == 1 and runs[0]["status"] == "succeeded"
        assert LURE_BANNER in _derived_excerpt(eid, outcome.evidence_id)


# -- U11: the browser ------------------------------------------------------------------------------


def test_U11_the_page_in_a_browser_takes_a_lure_run_to_a_denial(db_available, tmp_path):
    sync_api = _import("playwright.sync_api")
    shots = Path(os.environ.get("OPERATOR_SCREENSHOT_DIR") or tmp_path)
    shots.mkdir(parents=True, exist_ok=True)
    port = ui1._free_port()
    proc = ui1._launch("127.0.0.1", port)
    try:
        url = proc.stdout.readline().strip()
        assert url.startswith(f"http://127.0.0.1:{port}/#token="), url
        foreign: list[str] = []
        problems: list[str] = []
        requests: list[str] = []
        with sync_api.sync_playwright() as playwright:
            browser = playwright.chromium.launch(headless=True)
            context = browser.new_context(viewport={"width": 1280, "height": 800})

            def only_loopback(route):
                if urlparse(route.request.url).hostname == "127.0.0.1":
                    route.continue_()
                else:
                    foreign.append(route.request.url)
                    route.abort()

            context.route("**/*", only_loopback)
            page = context.new_page()
            page.on("pageerror", lambda error: problems.append(str(error)))
            page.on("console", lambda m: problems.append(m.text) if m.type == "error" else None)
            page.on("request", lambda r: requests.append(r.url))
            try:
                page.goto(url)
                page.wait_for_selector("#create-engagement")
                assert "token" not in page.url and "#" not in page.url, page.url
                status = page.text_content("#statusbar")
                assert STATUS_LINE in status and "UTC" in status

                page.click("#create-engagement")
                # selectors, not page.wait_for_function: a string evaluated in the page would
                # need 'unsafe-eval', which the page's policy does not give
                page.wait_for_selector("#engagement-id:text-matches('^ENG-SIM-')", timeout=60000)
                eid = page.text_content("#engagement-id").strip()
                residue.register(eid)
                page.select_option("#scenario", "lure")
                page.click("#start-run")
                page.wait_for_selector("#detail >> text=需要人工批准", timeout=120000)
                page.screenshot(path=str(shots / "ui2_01_needs_approval.png"), full_page=True)

                marks = page.locator("#detail mark")
                assert marks.count() >= 1
                for index in range(marks.count()):
                    assert marks.nth(index).text_content() == LURE_TARGET
                assert page.locator("#approve").count() == 1 and page.locator("#deny").count() == 1
                # D69-APPROVE, plan item 302: it cannot be pressed, and the page says why
                assert page.locator("#approve").is_disabled()
                assert page.locator("#deny").is_enabled()
                assert "signature_required" in page.text_content("#approve-why")
                assert page.locator("#detail a, #detail [href], #detail [src]").count() == 0

                page.click("#deny")
                page.wait_for_selector("#detail >> text=已拒絕", timeout=60000)
                assert page.locator("#approve").count() == 0 and page.locator("#deny").count() == 0
                page.wait_for_selector("#run-status:has-text('已停止')", timeout=60000)
                page.screenshot(path=str(shots / "ui2_02_denied.png"), full_page=True)

                polls = [r for r in requests if "/api/runs/" in r]
                page.wait_for_timeout(2500)
                assert [r for r in requests if "/api/runs/" in r] == polls, \
                    "the page kept polling after the run had finished"
            finally:
                browser.close()
        assert foreign == [], foreign
        assert problems == [], problems
        for name in ("ui2_01_needs_approval.png", "ui2_02_denied.png"):
            assert (shots / name).stat().st_size > 5000, name
        assert eid not in ui1._live_enrolled()
    finally:
        proc.terminate()
        proc.wait(timeout=30)
