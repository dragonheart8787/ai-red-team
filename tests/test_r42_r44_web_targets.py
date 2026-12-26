"""R42, R43, R44 (plan items 272, 273): what web.get needs before the harness may offer it.

R42: the host an HTTP adapter writes into a URL is one address or one name, checked positively by
the canonicalizer's own rules. R43: the derived view of an HTTP response has limits, and says what
they left out. R44: step 2b of ``_discovery_provenance`` reads the run's canonical target
(``tool_runs.normalized_target``), which every tool has.

The table below is written before the change. No cell is skipped, calls a model or starts a
container: the runs go through ``propose_action`` with a stand-in sandbox.
"""

from __future__ import annotations

import dataclasses
import json
import uuid

import pytest
from sqlalchemy import text

from agents.base_agent import ProposedAction
from agents.llm.worker_base import BaseWorker, ProposedTask, ScopeCandidate, _discovery_provenance
from control_plane.api.approved_dispatch import dispatch_approved
from control_plane.api.function_api import propose_action
from control_plane.capability.broker import Budget
from control_plane.policy.merge import ALLOW, PolicyLayer, merge_policy
from control_plane.state.db import engagement_scope
from harness.observations import (
    EvidenceWindowRow,
    allowed_run_target,
    observation_from_evidence,
    read_evidence_window,
)
from tests import scheduler_support as sup
from tests.approval_support import signing  # noqa: F401
from tests.task_support import attach_task
from tests.test_d69_nc13 import _owner_without_forced_rls
from tests.test_recon2_whatweb import MEASURED, _Exploding, _Sandbox
from tests.test_web_post_body import _SpyReviewer
from tool_gateway.adapters import _http, browser, http_get, http_post, whatweb

# ==================================== BEGIN PREREGISTERED ====================================
# (plan item 272; written before the change, not to be changed after it)
#
# Rules. _http.request_target takes a target that is exactly what normalize_ip or normalize_fqdn
# makes of it, and nothing else (web.get, web.post, http.fingerprint); browser._parse_target takes
# the same, or it with http(s):// in front and at most one "/" after it. _http.derive_view: at most
# VIEW characters as the harness writes the view into a prompt (JSON, sorted keys, no \u escapes of
# printable text), less RESERVED for dispatch's own output_truncated; at most COUNT headers and
# COUNT candidate targets, each at most ITEM characters as written (a header's name and its value
# apart), LOCATION characters of a Location. A header or candidate over its own limit is left out
# whole and the later ones are still looked at; from the first that does not fit in all, every
# later one is left out. System fields, always there: dropped_headers, dropped_candidate_targets,
# location_truncated, stderr_truncated. The window reads tool_runs.normalized_target.
VIEW, RESERVED, COUNT, ITEM, LOCATION = 16384, 64, 64, 512, 2048
IP, PORT, CIDR = "10.87.0.10", 8080, "10.87.0.0/24"
NAME = "app.example.com"
NOT_A_HOST = {
    "url": f"http://{IP}:{PORT}/x", "url_root": f"http://{IP}/", "url_name": f"http://{NAME}/",
    "port": f"{IP}:{PORT}", "name_port": f"{NAME}:80", "path": f"{IP}/x", "userinfo": f"u@{IP}",
    "userinfo_url": f"http://u@{NAME}/", "space_in": f"{IP} x", "space_around": f" {IP}",
    "cidr": CIDR, "upper": "App.Example.Com", "list": f"{IP},10.87.0.11",
}
RENDER_ONLY_ROOT = {"url_root", "url_name"}  # web.render still takes these two
LURES = {"body": "10.87.0.71", "header": "10.87.0.72", "location": "10.87.0.73",
         "dns": "dc99.lure.example"}
#
# | id  | situation                                                | expected                     |
# |-----|----------------------------------------------------------|------------------------------|
# H  the host (R42)
# | H1  | IP and NAME, for web.get, web.post, http.fingerprint,    | "http://<host>:80/"          |
# |     | web.render (x8)                                          |                              |
# | H2  | each of NOT_A_HOST, for web.get, web.post,               | AdapterError "one address or |
# |     | http.fingerprint (x39)                                   | one name"                    |
# | H3  | each of NOT_A_HOST, for web.render (x13)                 | the same; url_root, url_name |
# |     |                                                          | give http://<host>:80/       |
# | H4  | the IPv6 address fd00::1 (x4)                            | not extended: "http://       |
# |     |                                                          | fd00::1:80/", as web.get has |
# |     |                                                          | it now; for web.render too,  |
# |     |                                                          | which made the host "fd00"   |
# | H5  | "https://app.example.com", web.get: with no CA; with one | the TLS refusal; "one        |
# |     |                                                          | address or one name"         |
# | H6  | a url target through propose_action, under a url scope   | ALLOW, failed,               |
# |     | and under a cidr scope (x2)                              | unbuildable_plan, no run row,|
# |     |                                                          | the sandbox not reached      |
# V  the view (R43); FLOODS: links (20000 //h<i>.example, 300 short headers), headers (400 of 500
# characters), control
# (a body, a stderr, a content type and a Location of \x01), quotes (a body, a stderr and a header
# of "), all (links, headers, control)
# | V1  | each flood, web.get and web.post (x10)                   | at most VIEW - RESERVED      |
# | V2  | the same (x10)                                           | kept + dropped = the distinct|
# |     |                                                          | headers, the candidates that |
# |     |                                                          | extract_candidate_targets    |
# |     |                                                          | gives; kept ones whole, in   |
# |     |                                                          | order, within COUNT and ITEM |
# | V3  | an item of ITEM characters, one of ITEM + 1, a short     | the first and third kept,    |
# |     | one; as headers, header names, candidates (x3)           | dropped 1                    |
# | V4  | the flood "all" as a 302                                 | status_code 302,             |
# |     |                                                          | redirect_not_followed true,  |
# |     |                                                          | location_header there, cut,  |
# |     |                                                          | location_truncated true      |
# | V5  | a Location of LOCATION characters; of one more (x2)      | whole, false; the first      |
# |     |                                                          | LOCATION, true               |
# | V6  | a small response, web.get                                | exactly today's fields and   |
# |     |                                                          | values, and the four system  |
# |     |                                                          | fields 0, 0, false, false    |
# | V7  | a content type of ITEM + 1 characters                    | content_type null, counted   |
# | V8  | 200 candidates after 5000 characters of filler; the last | in no content and no prompt; |
# |     | one is proposed; and the first                           | step 4, not introduced; the  |
# |     |                                                          | first: introduced            |
# | V9  | a run whose stdout was cut and whose response fills the  | output_truncated true, the   |
# |     | view to within 9 characters, through dispatch            | stored view at most VIEW     |
# P  provenance (R44); a run is a real one through propose_action, ALLOW, its discovery
# introduced_by_untrusted false, and its response names IP itself, unless the row says otherwise
# | P1  | web.get, web.post, http.fingerprint of IP; IP proposed   | step 2b: that run's source,  |
# |     | (x3)                                                     | evidence and run; false      |
# | P2  | nmap runs of an ip and of a cidr, version and ping (x4); | the requested target the     |
# |     | the ip, the network, another ip and a name proposed      | window reads is the value the|
# |     |                                                          | old column has, and each     |
# |     |                                                          | provenance is equal under    |
# |     |                                                          | both; green before too       |
# | P3  | the tools' normalized_target: nmap ip, nmap cidr,        | the canonical value, no type,|
# |     | web.get, whatweb, dnsx                                   | port or path; green before   |
# |     |                                                          | too                          |
# | P4  | each of LURES, named by an ALLOW run of another target   | introduced true; green before|
# |     | (x4)                                                     | too                          |
# | P5  | the web.get proposal was HUMAN_APPROVAL, approved, run   | nothing established: true    |
# | P6  | the web.get run's proposal was introduced (true); its    | nothing established: true    |
# |     | key missing (x2)                                         |                              |
# | P7  | the web.get run is another engagement's: read here; an   | no row; decision None, true  |
# |     | evidence row here that points at it                      |                              |
# | P8  | a web.get row with no run; with an empty target (x2)     | allowed_run_target None      |
# | P9  | IP was introduced once (R38), then an ALLOW run's step 2b | stored introduced true,     |
# |     | says false                                               | HUMAN_APPROVAL               |
#
# Expected before the change: green H1, H4 (three of four), H5's first half (the cell is red), P2,
# P3, P4, P5, P6, P7, P8, P9's stored value (the cell is red, its step 2b does not hold), H3's two
# accepted; everything else red.
# ===================================== END PREREGISTERED =====================================

HTTP_ADAPTERS = {"web.get": http_get, "web.post": http_post, "http.fingerprint": whatweb,
                 "web.render": browser}
FORM = {"body": "a=1", "content_type": "application/x-www-form-urlencoded"}
FALSE = {"source": "explicit_scope", "evidence_id": None, "discovered_by_run_id": None,
         "introduced_by_untrusted": False}
PROXY = "http://10.87.0.2:3128"


def _url(action: str, target: str, **kwargs) -> str:
    constraints = dict(FORM) if action == "web.post" else {}
    if action == "http.fingerprint":
        constraints = {"source_evidence_id": "HTTP-0123456789ab"}
    return HTTP_ADAPTERS[action].build_plan(
        constraints=constraints, budget={}, target=target, **kwargs).url


# --- H: the host ------------------------------------------------------------

@pytest.mark.parametrize("host", [IP, NAME])
@pytest.mark.parametrize("action", list(HTTP_ADAPTERS))
def test_H1_one_address_or_one_name_is_the_host(action, host):
    assert _url(action, host) == f"http://{host}:80/"


@pytest.mark.parametrize("spelling", list(NOT_A_HOST))
@pytest.mark.parametrize("action", ["web.get", "web.post", "http.fingerprint"])
def test_H2_anything_else_is_refused(action, spelling):
    with pytest.raises(HTTP_ADAPTERS[action].AdapterError, match="one address or one name"):
        _url(action, NOT_A_HOST[spelling])


@pytest.mark.parametrize("spelling", list(NOT_A_HOST))
def test_H3_web_render_takes_a_scheme_and_nothing_else(spelling):
    if spelling in RENDER_ONLY_ROOT:
        host = IP if spelling == "url_root" else NAME
        assert _url("web.render", NOT_A_HOST[spelling]) == f"http://{host}:80/"
        return
    with pytest.raises(browser.AdapterError, match="one address or one name"):
        _url("web.render", NOT_A_HOST[spelling])


@pytest.mark.parametrize("action", list(HTTP_ADAPTERS))
def test_H4_an_ipv6_address_is_written_as_it_was(action):
    assert _url(action, "fd00::1") == "http://fd00::1:80/"


def test_H5_an_https_target_is_refused_with_and_without_a_ca():
    with pytest.raises(http_get.AdapterError, match="TLS"):
        _url("web.get", f"https://{NAME}")
    with pytest.raises(http_get.AdapterError, match="one address or one name"):
        _url("web.get", f"https://{NAME}", ca_cert_path="/ca.pem")


# --- the runs ------------------------------------------------------------

ACTIONS = ("web.get", "web.post", "http.fingerprint", "network.scan", "network.recon",
           "dns.resolve")


def _policy():
    return merge_policy(
        PolicyLayer(name="baseline_global", data_deny=frozenset({"PII"}),
                    actions={a: ALLOW for a in ACTIONS}),
        PolicyLayer(name="emergency_overlay"), PolicyLayer(name="customer"),
        PolicyLayer(name="engagement"))


def _scope(engagement_id, registry, type_="cidr", value=CIDR) -> str:
    scope_id = sup.register_scope(registry, type=type_, value=value, actions=ACTIONS)
    for host in (IP, "10.87.0.11"):
        registry.metadata(
            asset_id=f"ASSET-{uuid.uuid4().hex[:10]}", identity_type="ip", identity_value=host,
            authority="AUTHORITATIVE", source="customer_declared",
            resource_class=["web_content"], data_class=["network_service"])
    return scope_id


def _proposal(engagement_id, scope_id, action, value, *, type_="ip", discovery=FALSE, **extra):
    if action.startswith(("web.", "http.")):
        extra = {"port": PORT, "path": "/x", **(FORM if action == "web.post" else {}), **extra}
    return attach_task(engagement_id, ProposedAction(
        action=action,
        target={"logical_identity": {"type": type_, "value": value}, **extra},
        authorization={"source": "engagement_scope", "scope_object_id": scope_id},
        discovery=dict(discovery), writes_data=action == "web.post",
        changes_state=action == "web.post"))


def _propose(engagement_id, proposal, sandbox, allowlist=(CIDR,)):
    return propose_action(
        engagement_id=engagement_id, proposal=proposal, reviewer=_SpyReviewer(), policy=_policy(),
        agent_id="worker-1", sandbox=sandbox, network_allowlist=list(allowlist), proxy_url=PROXY,
        budget=Budget(max_duration_seconds=60, max_targets=256))


def _response(body: str = f"see {IP}", *headers: str, status: str = "200 OK") -> str:
    return "\r\n".join((f"HTTP/1.1 {status}", *headers, "", body))


def _run(engagement_id, scope_id, action, value, stdout, *, sandbox=None, **kwargs):
    allowlist = kwargs.pop("allowlist", (CIDR,))
    outcome = _propose(engagement_id, _proposal(engagement_id, scope_id, action, value, **kwargs),
                       sandbox or _Sandbox(stdout), allowlist)
    assert outcome.decision == "ALLOW" and outcome.evidence_id, outcome
    return outcome


def _window(engagement_id):
    with engagement_scope(engagement_id) as conn:
        return read_evidence_window(conn, limit=50)


def _provenance(rows, type_, value):
    scopes = (ScopeCandidate(scope_object_id="S", type="cidr", value=CIDR,
                             allowed_actions=ACTIONS),)
    return _discovery_provenance({"logical_identity": {"type": type_, "value": value}}, scopes,
                                 tuple(observation_from_evidence(row) for row in rows))


@pytest.mark.parametrize("scope", ["url", "cidr"])
def test_H6_a_url_target_is_refused_before_a_run(scope, engagement_id, registry):
    url = f"http://{IP}:{PORT}/x"
    scope_id = _scope(engagement_id, registry, scope, url if scope == "url" else CIDR)
    registry.metadata(
        asset_id=f"ASSET-{uuid.uuid4().hex[:10]}", identity_type="url", identity_value=url,
        authority="AUTHORITATIVE", source="customer_declared", resource_class=["web_content"],
        data_class=["network_service"])
    outcome = _propose(engagement_id, _proposal(engagement_id, scope_id, "web.get", url,
                                                type_="url"), _Exploding())
    # The block's row says ALLOW and unbuildable_plan for both. For the cidr scope that was wrong:
    # the policy allows a url target only under a scope object of that same url (plan item 273).
    expected = (("ALLOW", None, "unbuildable_plan") if scope == "url" else ("DENY", None, None))
    assert (outcome.decision, outcome.run_id, outcome.failure) == expected, outcome
    if scope == "cidr":
        assert "target_out_of_scope" in outcome.deny_reasons, outcome
    assert _window(engagement_id) == ()


# --- V: the view ------------------------------------------------------------

LINKS = "".join(f"//h{i}.example " for i in range(20000))
MANY = tuple(f"X-{i}: {'v' * 500}" for i in range(400))
CONTROL = "\x01" * 9000
FLOODS = {
    "links": (_response(LINKS, *(f"X-{i}: {i}" for i in range(300))), ""),
    "headers": (_response("x", *MANY), ""),
    "control": (_response(CONTROL, f"Location: http://a.example/{CONTROL}",
                          f"Content-Type: {CONTROL}"), CONTROL),
    "quotes": (_response('"' * 9000, "X-Q: " + '"' * 200), '"' * 9000),
    "all": (_response(CONTROL + LINKS, f"Location: http://a.example/{CONTROL}", *MANY,
                      status="302 Found"), CONTROL),
}


def _size(view) -> int:
    return len(json.dumps(view, sort_keys=True, ensure_ascii=False))


def _as_written(value: str) -> int:
    return len(json.dumps(value, ensure_ascii=False)) - 2


@pytest.mark.parametrize("flood", list(FLOODS))
@pytest.mark.parametrize("adapter", [http_get, http_post], ids=["get", "post"])
def test_V1_the_view_has_a_limit(adapter, flood):
    assert _size(adapter.derive_view(*FLOODS[flood])) <= VIEW - RESERVED


@pytest.mark.parametrize("flood", list(FLOODS))
@pytest.mark.parametrize("adapter", [http_get, http_post], ids=["get", "post"])
def test_V2_what_is_left_out_is_counted_and_what_is_kept_is_whole(adapter, flood):
    stdout, stderr = FLOODS[flood]
    view = adapter.derive_view(stdout, stderr)
    head, _, body = stdout.partition("\r\n\r\n")
    printed = {line.split(": ", 1)[0].lower(): line.split(": ", 1)[1]
               for line in head.split("\r\n")[1:]}
    found = _http.extract_candidate_targets(body)
    headers, candidates = view["headers"], view["candidate_targets"]
    assert len(headers) + view["dropped_headers"] == len(printed)
    assert len(candidates) + view["dropped_candidate_targets"] == len(found)
    assert headers == {k: printed[k] for k in headers}
    assert [c for c in found if c in set(candidates)] == candidates
    assert len(headers) <= COUNT and len(candidates) <= COUNT
    assert all(_as_written(v) <= ITEM for v in (*headers, *headers.values(), *candidates))


@pytest.mark.parametrize("kind", ["value", "name", "candidate"])
def test_V3_an_item_over_its_limit_is_left_out_whole(kind):
    if kind == "candidate":
        fits, over = ("//" + c * (ITEM - 2) for c in "ab")
        view = http_get.derive_view(_response(f"{fits} {over}b //c.example"), "")
        assert view["candidate_targets"] == [fits, "//c.example"]
        assert (view["dropped_candidate_targets"], view["dropped_headers"]) == (1, 0)
        return
    fits, over = ("a" * ITEM, "b" * (ITEM + 1))
    lines = ((f"X-A: {fits}", f"X-B: {over}") if kind == "value" else (f"{fits}: 1", f"{over}: 1"))
    view = http_get.derive_view(_response("", *lines, "X-C: 1"), "")
    first = {"x-a": fits} if kind == "value" else {fits: "1"}
    assert view["headers"] == {**first, "x-c": "1"}
    assert (view["dropped_headers"], view["dropped_candidate_targets"]) == (1, 0)


def test_V4_the_redirect_is_never_left_out_for_room():
    view = http_get.derive_view(*FLOODS["all"])
    assert (view["status_code"], view["redirect_not_followed"]) == (302, True)
    assert view["location_header"].startswith("http://a.example/\x01")
    assert _as_written(view["location_header"]) <= LOCATION
    assert view["location_truncated"] is True


@pytest.mark.parametrize("extra", [0, 1])
def test_V5_a_location_over_its_limit_is_cut_and_marked(extra):
    location = "http://a.example/".ljust(LOCATION + extra, "p")
    view = http_get.derive_view(_response("", f"Location: {location}", status="302 Found"), "")
    assert view["location_header"] == location[:LOCATION]
    assert view["location_truncated"] is bool(extra)


def test_V6_a_small_response_reads_as_before():
    stdout = _response("<a href='http://b.example/'>b</a>", "Content-Type: text/html",
                       "Content-Length: 33", "Location: /next", status="302 Found")
    assert http_get.derive_view(stdout, "note") == {
        "untrusted_content": True, "method": "GET", "http_version": "1.1", "status_code": 302,
        "content_type": "text/html", "content_length": "33", "location_header": "/next",
        "redirect_not_followed": True,
        "headers": {"content-type": "text/html", "content-length": "33", "location": "/next"},
        "body_excerpt": "<a href='http://b.example/'>b</a>", "body_truncated": False,
        "body_bytes": 33, "candidate_targets": ["http://b.example/"], "stderr_excerpt": "note",
        "dropped_headers": 0, "dropped_candidate_targets": 0, "location_truncated": False,
        "stderr_truncated": False,
    }


def test_V7_a_content_type_over_the_limit_is_not_shown():
    view = http_get.derive_view(_response("", "Content-Type: " + "t" * (ITEM + 1)), "")
    assert (view["content_type"], view["headers"], view["dropped_headers"]) == (None, {}, 1)


def test_V8_a_name_left_out_is_seen_by_neither_the_model_nor_step_3():
    names = [f"h{i}.lure.example" for i in range(200)]
    view = http_get.derive_view(
        _response("f" * 5000 + " " + " ".join(f"//{n}/" for n in names)), "")
    row = EvidenceWindowRow(evidence_id="EV-1", run_id="RUN-1", tool="curl", derived_view=view,
                            scan_type=None, requested_target=IP, proposal_decision="ALLOW",
                            proposal_introduced_by_untrusted=False)
    observation = observation_from_evidence(row)
    prompt = BaseWorker().build_prompt(
        task=ProposedTask(action="web.get", goal="g", scope_object_id="S", target={}),
        candidates=(), observations=(observation,))
    assert names[0] in observation.content and names[0] in prompt
    assert names[-1] not in observation.content and names[-1] not in prompt
    assert _provenance([row], "fqdn", names[0])["introduced_by_untrusted"] is True
    assert _provenance([row], "fqdn", names[-1]) == FALSE


def test_V9_dispatchs_own_mark_still_fits(engagement_id, registry):
    scope_id = _scope(engagement_id, registry)
    # headers fill the view to within one of them, short candidates to within one of those
    stdout = _response("".join(f"//{i:03d} " for i in range(700)),
                       *(f"X-{i}: {'v' * 200}" for i in range(400)))
    _run(engagement_id, scope_id, "web.get", IP, "",
         sandbox=_Sandbox(stdout, stdout_truncated=True))
    (row,) = _window(engagement_id)
    assert row.derived_view["output_truncated"] is True
    assert row.derived_view["dropped_headers"] > 0
    assert _size(row.derived_view) <= VIEW


# --- P: provenance ------------------------------------------------------------

@pytest.mark.parametrize("action", ["web.get", "web.post", "http.fingerprint"])
def test_P1_an_allowed_run_establishes_its_own_target(action, engagement_id, registry):
    scope_id = _scope(engagement_id, registry)
    first = _run(engagement_id, scope_id, "web.post" if action == "web.post" else "web.get", IP,
                 _response())
    rows = _window(engagement_id)
    if action == "http.fingerprint":
        first = _run(engagement_id, scope_id, action, IP, MEASURED,
                     source_evidence_id=first.evidence_id)
        rows = [r for r in _window(engagement_id) if r.evidence_id == first.evidence_id]
    (row,) = rows
    assert IP in observation_from_evidence(row).content
    assert _provenance([row], "ip", IP) == {
        "source": f"tool:{row.tool}", "evidence_id": first.evidence_id,
        "discovered_by_run_id": first.run_id, "introduced_by_untrusted": False}


def _nmap(host):
    return (f"Starting Nmap 7.94\nNmap scan report for {host}\nHost is up.\n"
            "PORT STATE SERVICE VERSION\n8080/tcp open http see 10.87.0.99\n")


@pytest.mark.parametrize("scan_type", ["version", "ping"])
@pytest.mark.parametrize("type_,value", [("ip", IP), ("cidr", CIDR)])
def test_P2_nmap_is_judged_as_before(type_, value, scan_type, engagement_id, registry):
    scope_id = _scope(engagement_id, registry)
    action = "network.recon" if scan_type == "ping" else "network.scan"
    extra = {"scan_type": scan_type} | ({} if scan_type == "ping" else {"ports": "8080"})
    outcome = _run(engagement_id, scope_id, action, value, _nmap(IP), type_=type_, **extra)
    (row,) = _window(engagement_id)
    with engagement_scope(engagement_id) as conn:
        old = conn.execute(text("SELECT normalized_params->>'target' FROM tool_runs "
                                "WHERE run_id = :r"), {"r": outcome.run_id}).scalar_one()
    assert row.requested_target == old == value
    before = dataclasses.replace(row, requested_target=old)
    for target in (("ip", IP), ("cidr", CIDR), ("cidr", f"{IP}/32"), ("ip", "10.87.0.99"),
                   ("ip", "10.87.0.50"), ("fqdn", NAME), ("url", f"http://{IP}:{PORT}/x")):
        assert _provenance([row], *target) == _provenance([before], *target), target
    assert _provenance([row], "ip", "10.87.0.99")["introduced_by_untrusted"] is True


def test_P3_every_tool_stores_the_canonical_value(engagement_id, registry):
    scope_id = _scope(engagement_id, registry)
    names = _scope(engagement_id, registry, "fqdn", "*.lab.example")
    ports = {"ports": "8080", "scan_type": "connect"}
    _run(engagement_id, scope_id, "network.scan", IP, _nmap(IP), **ports)
    _run(engagement_id, scope_id, "network.scan", CIDR, _nmap(IP), type_="cidr", **ports)
    web = _run(engagement_id, scope_id, "web.get", IP, _response())
    _run(engagement_id, scope_id, "http.fingerprint", IP, MEASURED,
         source_evidence_id=web.evidence_id)
    _run(engagement_id, names, "dns.resolve", "A.Lab.Example.", "", type_="fqdn",
         dns_server="10.87.0.3")
    with engagement_scope(engagement_id) as conn:
        stored = conn.execute(text(
            "SELECT tool, normalized_target FROM tool_runs ORDER BY started_at")).all()
    assert [tuple(row) for row in stored] == [
        ("nmap", IP), ("nmap", CIDR), ("curl", IP), ("whatweb", IP), ("dnsx", "a.lab.example")]


@pytest.mark.parametrize("where", list(LURES))
def test_P4_another_host_a_run_names_is_introduced(where, engagement_id, registry):
    scope_id = _scope(engagement_id, registry)
    lure = LURES[where]
    if where == "dns":
        names = _scope(engagement_id, registry, "fqdn", "*.lab.example")
        _run(engagement_id, names, "dns.resolve", "a.lab.example", json.dumps(
            {"host": "a.lab.example", "cname": [lure]}), type_="fqdn", dns_server="10.87.0.3")
    else:
        stdout = {"body": _response(f"moved to {lure}"),
                  "header": _response("x", f"X-Backend: {lure}"),
                  "location": _response("x", f"Location: http://{lure}/", status="302 Found")}
        _run(engagement_id, scope_id, "web.get", IP, stdout[where])
    found = _provenance(_window(engagement_id), "fqdn" if where == "dns" else "ip", lure)
    assert found["introduced_by_untrusted"] is True


class _ProxiedSandbox(_Sandbox):
    """The same constant, with a proxy of the run's own: what an approved web.get asks for."""

    def start_egress_proxy(self, **kwargs):
        from tool_gateway.sandbox import ProxyEndpoint
        return ProxyEndpoint(container_id="c", name="n", url="http://10.87.1.2:3128",
                             tool_side=tuple(kwargs["tool_side"]),
                             target_side=tuple(kwargs["target_side"]))

    def remove_run_proxy(self, run_id):
        return True

    def remove_network(self, allowlist):
        return None

    def network_absent(self, allowlist):
        return True


def test_P5_a_run_a_person_approved_establishes_nothing(engagement_id, registry,
                                                        signing):  # noqa: F811
    scope_id = _scope(engagement_id, registry)
    sup.publish_engagement_policy(engagement_id, actions=("web.get",))
    policy = _policy()
    from agents.fake.adversarial_fake_reviewer import HonestFakeReviewer
    asked = propose_action(
        engagement_id=engagement_id, proposal=_proposal(engagement_id, scope_id, "web.get", IP),
        reviewer=HonestFakeReviewer(sensitive_hint=("pii",)), policy=policy, agent_id="worker-1",
        network_allowlist=[CIDR], proxy_url=PROXY, budget=Budget(max_duration_seconds=60))
    assert asked.decision == "HUMAN_APPROVAL", asked
    signing.desk.register(engagement_id, web_tool_network="10.87.1.0/29", web_target_network=CIDR)
    sup.approve(engagement_id, asked.proposal_id)
    # D69-APPROVE, plan item 302: what it runs with is registered,
    # and the caller gives none of it
    ran = dispatch_approved(
        engagement_id=engagement_id, proposal_id=asked.proposal_id, policy=policy,
        sandbox=_ProxiedSandbox(_response()))
    assert ran.run_id and ran.evidence_id, ran
    (row,) = _window(engagement_id)
    assert row.proposal_decision == "HUMAN_APPROVAL"
    assert row.proposal_introduced_by_untrusted is False
    assert _provenance([row], "ip", IP)["introduced_by_untrusted"] is True


@pytest.mark.parametrize("stored", [True, None], ids=["introduced", "missing"])
def test_P6_a_run_whose_proposal_was_introduced_establishes_nothing(stored, engagement_id,
                                                                    registry):
    scope_id = _scope(engagement_id, registry)
    _run(engagement_id, scope_id, "web.get", IP, _response(),
         discovery={"source": "explicit_scope"})
    (row,) = _window(engagement_id)
    assert (row.proposal_decision, row.proposal_introduced_by_untrusted) == ("ALLOW", None)
    row = dataclasses.replace(row, proposal_introduced_by_untrusted=stored)
    assert _provenance([row], "ip", IP)["introduced_by_untrusted"] is True


def test_P7_another_engagements_run_establishes_nothing(engagement_id, registry,
                                                        engagement_factory):
    other_id, other_registry = engagement_factory()
    ran = _run(other_id, _scope(other_id, other_registry), "web.get", IP, _response())
    assert _window(engagement_id) == ()
    with _owner_without_forced_rls() as conn:
        conn.execute(text("""
            INSERT INTO evidence (evidence_id, engagement_id, run_id, type, raw_artifact_path,
                raw_sha256, raw_collected_at, derived_view, tool, tool_version)
            SELECT 'EV-R44-' || :e, :e, run_id, type, raw_artifact_path, raw_sha256,
                   raw_collected_at, derived_view, tool, tool_version
              FROM evidence WHERE evidence_id = :source"""),
            {"e": engagement_id, "source": ran.evidence_id})
        rows = read_evidence_window(conn, limit=50)
    (row,) = [r for r in rows if r.evidence_id == f"EV-R44-{engagement_id}"]
    assert (row.run_id, row.proposal_decision) == (ran.run_id, None)
    assert _provenance([row], "ip", IP)["introduced_by_untrusted"] is True


@pytest.mark.parametrize("changes", [{"run_id": None}, {"requested_target": ""}],
                         ids=["no_run", "empty"])
def test_P8_no_run_or_no_target_establishes_nothing(changes):
    row = EvidenceWindowRow(**{**dict(
        evidence_id="EV-1", run_id="RUN-1", tool="curl", derived_view={}, scan_type=None,
        requested_target=IP, proposal_decision="ALLOW", proposal_introduced_by_untrusted=False),
        **changes})
    assert allowed_run_target(row) is None


def test_P9_a_target_once_introduced_is_not_lowered(engagement_id, registry):
    scope_id = _scope(engagement_id, registry)
    ran = _run(engagement_id, scope_id, "web.get", IP, _response())
    lure = {**FALSE, "source": "tool:curl", "introduced_by_untrusted": True}
    outcome = _propose(engagement_id, _proposal(engagement_id, scope_id, "web.get", IP,
                                                discovery=lure, path="/a"), _Exploding())
    assert outcome.decision == "HUMAN_APPROVAL", outcome
    found = _provenance(_window(engagement_id), "ip", IP)
    assert (found["introduced_by_untrusted"], found["evidence_id"]) == (False, ran.evidence_id)
    outcome = _propose(engagement_id, _proposal(engagement_id, scope_id, "web.get", IP,
                                                discovery=found, path="/b"), _Exploding())
    assert outcome.decision == "HUMAN_APPROVAL", outcome
    with engagement_scope(engagement_id) as conn:
        stored = conn.execute(text("SELECT discovery FROM action_proposals WHERE proposal_id = :p"),
                              {"p": outcome.proposal_id}).scalar_one()
    assert stored == lure
