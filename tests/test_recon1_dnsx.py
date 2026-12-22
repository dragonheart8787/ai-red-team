"""Recon batch 1: dns.resolve (dnsx) against the lab's DNS server, and the D49 check shared with
ad.collect (plan items 260 and 261; docs/ADR_DNSX.md).

The table below was written and committed (commit A) before any of it was implemented or run.
Names this file needs from the implementation are looked up inside the cells, and the images'
names are read from their build scripts, so that at commit A the file collects and each cell
fails or passes on its own.
"""

from __future__ import annotations

import importlib
import io
import ipaddress
import json
import re
import subprocess
import tarfile
import time
import uuid
from pathlib import Path

import dns.flags
import dns.message
import dns.rcode
import dns.rdatatype
import pytest
from sqlalchemy import text

# ==================================== BEGIN PREREGISTERED ====================================
# Recon batch 1 table (plan item 260). Written at commit A, before the implementation; run first
# at B. LAB = 10.96.75.0/24, lab-dns at 10.96.75.53, zone lab.cyberorch.test.
#
# D  the adapter (tool_gateway/adapters/dnsx.py) and its dispatch
# | D1×5 | build_plan refuses, with an AdapterError that names the reason (ASN, comma, FUZZ,    |
# |      | localhost), the targets as15169, AS1, a comma list, a FUZZ name and localhost        |
# | D2a  | the argv, exactly: /usr/bin/dnsx -l <fqdn> -r <dns_server>:53 -a -aaaa -cname -mx   |
# |      | -ns -txt -soa -resp -j -or -silent -nc -duc -retry 1 -t 1 -timeout 3s               |
# | D2b  | for several targets the argv has -duc, -r exactly once, and none of -recon -axfr     |
# |      | -asn -cdn -proxy -auth -trace -hf -w -d -wd                                          |
# | D2c×4| no dns_server, one with a port, a name, a number: AdapterError (never a default)     |
# | D3a  | dispatch_scan, dns_server outside network_allowlist: FAILED unbuildable_plan, the    |
# |      | audit error is D49's text exactly, no tool_runs row, the sandbox is not reached     |
# | D3b  | inside: the sandbox is reached once, with -r 10.96.75.53:53 and the allowlist [LAB]  |
# | D3c  | no network_allowlist: FAILED unbuildable_plan ("needs an explicit                    |
# |      | network_allowlist"), the sandbox is not reached                                       |
# | D4a  | derive_view of lines measured in the lab: the record fields kept, record_count, and  |
# |      | none of status_code, internal_ips, has_internal_ips, resolver, timestamp,            |
# |      | query-time, raw anywhere in the view                                                 |
# | D4b  | a line that injects record_count, untrusted_content and long values, and a line that |
# |      | is not JSON: the system's counts and flag win, values are cut to 255, unparsable 1  |
# | D4c  | stderr with dnsx's "failed to resolve" warning: derive_view raises ValueError (the   |
# |      | run is FAILED view_failed, never an empty answer)                                    |
# | D4d  | empty stdout, no warning (every query REFUSED, measured): records [], count 0       |
# | D5a  | DNSX_VERSION == build_dnsx_image.sh's DNSX_VERSION default; tool_version() ==        |
# |      | "dnsx-1.3.1"                                                                         |
# | D5b  | the script's DNSX_SHA256 default is the release checksum 438b9646...a9533, and the   |
# |      | script runs sha256sum -c before it extracts the zip                                  |
# L  locks (expected green at A: they hold today and must keep holding)
# | L1   | the harness's Observation of a dnsx evidence row has observed_identities == ()       |
# | L2   | with that Observation, a name read from a record (a CNAME target) proposed as a     |
# |      | target is introduced_by_untrusted, and authz.rego gives it untrusted_discovery_source |
# |      | (human approval); an offered scope object's name is not                              |
# | L3   | harness ALLOWED_ACTIONS == ("network.scan", "network.recon")                         |
# | L4   | scheduler SUPPORTED_ACTIONS does not contain dns.resolve                             |
# AD ad.collect unchanged
# | AD1  | dispatch.dns_server_outside_allowlist equals D49's inline code (copied below) on a   |
# |      | grid of servers and allowlists; dispatch_collection with the same out-of-allowlist   |
# |      | input writes the same refusal (outcome, audit row: event, subject, decision,         |
# |      | reasons, payload to the byte) and no run, and an in-allowlist one reaches the        |
# |      | sandbox with the same command tail                                                   |
# N  the lab's DNS server, on LAB: built by this file's fixture from build_lab_dns_image.sh into
#    a temporary tag (removed after), so the cells test the source as it is; CI also builds
#    cyberorch/lab-dns:local, which K2b2's K1 scans
# | N1   | every preset record is answered NOERROR, AA, with exactly the preset values         |
# | N2   | an unknown name, a known name with a type it has no record of, ANY, type 99:       |
# |      | REFUSED, no answers                                                                  |
# | N3   | RD set: a name outside the table is REFUSED, and every reply has RA = 0             |
# | N4   | AXFR: REFUSED; TCP 53 is not open                                                    |
# | N5   | the image's CMD is python3 -I -S -u; its tree holds no site-packages, dist-packages, |
# |      | .pth                                                                                 |
# | N6   | a real DockerSandbox: dns_server outside the allowlist creates no dnsx container    |
# | N7   | end to end, real sandbox, real dnsx: SUCCEEDED, the view has the alias's CNAME and   |
# |      | A, and lab-dns logged exactly seven queries for it, one per type, from one address   |
#
# Predictions at commit A (this file is not run before B): green at A: L1, L2, L3, L4. Red at A
# (no adapter, no shared function, no build scripts): D1×5, D2a, D2b, D2c×4, D3a, D3b, D3c, D4a-d,
# D5a, D5b, AD1, N1-N7. At B: every cell green here; in CI every cell green (both images are
# built by the workflow at B).
#
# Shape, found before A by running the existing suites with the implementation in the working
# tree: tests/test_k2b2_images.py K2 needs SCANNED | EXCLUDED == the CI-built cyberorch images,
# so B adds both images to SCANNED (+2 K1 cells). test_tool_conformance gains T2, B and E×6 cells
# for the new row (+8); the per-adapter parametrized suites gain one adapter's cells; nc8 C1 gains
# one cell per new mutation. No pre-registered block changes.
#
# Mutations (scripts/mutations_recon1.py, commit B), each must turn its named cells red:
# M1 the ^as\d+$ refusal removed -> D1[as15169], D1[AS1]; M2 -duc removed -> D2a, D2b; M3 -r
# removed -> D2a, D2b; M4 dispatch_scan skips the dns_server check -> D3a; M5 the harness gives
# dnsx rows observed identities -> L1, L2; M6 the build script's checksum check removed -> D5b;
# M7 lab-dns answers a name outside its table -> N2, N3; M8 the comma refusal removed ->
# D1[comma]; M9 dispatch_collection no longer calls the shared check -> AD1 and
# tests/test_dispatch_collection.py::test_dns_server_outside_network_allowlist_is_refused_as_
# unbuildable.
# ===================================== END PREREGISTERED =====================================

ROOT = Path(__file__).resolve().parents[1]
IMAGES = ROOT / "tool_gateway" / "images"
LAB_CIDR = "10.96.75.0/24"
LAB_DNS_IP = "10.96.75.53"
ZONE = "lab.cyberorch.test"
OUTSIDE = "203.0.113.5"
RELEASE_SHA256 = "438b964653056dd51dcfe614b1a16f8bced3cc48a1d27bc07cc6fdf2ef2a9533"
BUDGET = {"max_duration_seconds": 30}

#: Lines dnsx 1.3.1 printed in the lab (plan item 260), kept as they came.
LAB_LINES = [
    '{"host":"alias.lab.cyberorch.test","ttl":300,"resolver":["10.96.75.53:53"],"a":["10.96.75.80"'
    '],"aaaa":["fd00:96:75::80"],"cname":["www.lab.cyberorch.test"],"has_internal_ips":true,'
    '"internal_ips":["10.96.75.80","fd00:96:75::80"],"status_code":"NOERROR",'
    '"timestamp":"2026-12-21T23:49:16.829037027Z","query-time":"2ms"}',
    '{"host":"lab.cyberorch.test","ttl":300,"resolver":["10.96.75.53:53"],'
    '"mx":["mail.lab.cyberorch.test"],"soa":[{"name":"lab.cyberorch.test",'
    '"ns":"ns.lab.cyberorch.test","mailbox":"hostmaster.lab.cyberorch.test","serial":1,'
    '"refresh":3600,"retry":600,"expire":86400,"minttl":300}],"ns":["ns.lab.cyberorch.test"],'
    '"txt":["v=lab1 recon batch 1"],"status_code":"NOERROR",'
    '"timestamp":"2026-12-21T23:49:17.769677226Z","query-time":"2ms"}',
]
DROPPED_KEYS = ("status_code", "internal_ips", "has_internal_ips", "resolver", "timestamp",
                "query-time", "raw")
UNANSWERED = "[WRN] 1 domains failed to resolve (consider increasing -retry or reducing -threads)\n"


def _dnsx():
    return importlib.import_module("tool_gateway.adapters.dnsx")


def _script(name: str) -> str:
    return (IMAGES / name).read_text()


def _script_default(name: str, var: str) -> str:
    found = re.search(rf'^{var}="\$\{{{var}:-([^}}]+)\}}"', _script(name), re.M)
    assert found, f"{name} has no {var} default"
    return found.group(1)


def _plan(target: str, **constraints):
    return _dnsx().build_plan(constraints=constraints, budget=BUDGET, target=target)


# --- D1, D2: the command ---------------------------------------------------------------------

@pytest.mark.parametrize("target,reason", [
    ("as15169", "ASN"), ("AS1", "ASN"),
    ("www.lab.cyberorch.test,alias.lab.cyberorch.test", "comma"),
    ("FUZZ.lab.cyberorch.test", "FUZZ"), ("localhost", "localhost"),
], ids=["as15169", "AS1", "comma", "FUZZ", "localhost"])
def test_D1_targets_dnsx_would_expand_are_refused(target, reason):
    dnsx = _dnsx()
    with pytest.raises(dnsx.AdapterError, match=reason):
        _plan(target, dns_server=LAB_DNS_IP)


def test_D2a_the_command_exactly():
    plan = _plan("alias.lab.cyberorch.test", dns_server=LAB_DNS_IP)
    assert list(plan.command) == [
        "/usr/bin/dnsx", "-l", "alias.lab.cyberorch.test", "-r", "10.96.75.53:53",
        "-a", "-aaaa", "-cname", "-mx", "-ns", "-txt", "-soa",
        "-resp", "-j", "-or", "-silent", "-nc", "-duc",
        "-retry", "1", "-t", "1", "-timeout", "3s",
    ]


def test_D2b_no_update_check_one_resolver_and_no_mode_that_reaches_further():
    forbidden = {"-recon", "-axfr", "-asn", "-cdn", "-proxy", "-auth", "-trace", "-hf", "-w",
                 "-d", "-wd"}
    for target in ("www.lab.cyberorch.test", "lab.cyberorch.test", "a-b.c.example"):
        command = list(_plan(target, dns_server=LAB_DNS_IP).command)
        assert "-duc" in command
        assert command.count("-r") == 1
        assert command[command.index("-r") + 1] == "10.96.75.53:53"
        assert not forbidden & set(command), command


@pytest.mark.parametrize("constraints", [
    {}, {"dns_server": "10.96.75.53:53"}, {"dns_server": "ns.lab.cyberorch.test"},
    {"dns_server": 5},
], ids=["absent", "with-port", "name", "number"])
def test_D2c_a_missing_or_malformed_dns_server_is_refused(constraints):
    dnsx = _dnsx()
    with pytest.raises(dnsx.AdapterError):
        _plan("www.lab.cyberorch.test", **constraints)


# --- D3: dispatch ----------------------------------------------------------------------------

def _uid(prefix: str) -> str:
    return f"{prefix}-{uuid.uuid4().hex[:10]}"


def _dns_proposal(conn, engagement_id: str, target: str) -> str:
    proposal_id = _uid("PROP")
    conn.execute(
        text("""
            INSERT INTO action_proposals (proposal_id, engagement_id, agent_id,
                request_idempotency_key, dispatch_state, action, target,
                "authorization", discovery, decision)
            VALUES (:pid, :eid, 'fake-worker', :key, 'queued', 'dns.resolve',
                    CAST(:target AS jsonb), CAST(:auth AS jsonb),
                    CAST(:disc AS jsonb), 'ALLOW')
        """),
        {"pid": proposal_id, "eid": engagement_id, "key": f"key-{proposal_id}",
         "target": json.dumps({"logical_identity": {"type": "fqdn", "value": target}}),
         "auth": '{"source": "engagement_scope", "scope_object_id": "SCOPE-1"}',
         "disc": '{"source": "explicit_scope"}'},
    )
    return proposal_id


def _dns_capability(conn, engagement_id: str, dns_server: str):
    from control_plane.capability.broker import Budget, issue_capability
    result = issue_capability(
        conn, engagement_id=engagement_id, capability_id=_uid("CAP"), agent_id="fake-worker",
        action="dns.resolve", actor="orchestrator", constraints={"dns_server": dns_server},
        budget=Budget(max_duration_seconds=30), ttl_seconds=60,
    )
    assert result.issued is True, result.reasons
    return result.capability


def _dispatch_dns(conn, engagement_id, *, dns_server, sandbox, network_allowlist,
                  target="alias.lab.cyberorch.test"):
    from control_plane.orchestrator.dispatch import dispatch_scan
    capability = _dns_capability(conn, engagement_id, dns_server)
    return capability, dispatch_scan(
        engagement_id=engagement_id,
        proposal_id=_dns_proposal(conn, engagement_id, target),
        capability=capability, target=target, actor="orchestrator", sandbox=sandbox,
        network_allowlist=network_allowlist,
        execution_context={"nonce": uuid.uuid4().hex},
    )


def _refusals(conn, engagement_id: str):
    return conn.execute(
        text("SELECT actor, event_type, subject_type, subject_id, decision, reasons, payload "
             "FROM audit_log WHERE engagement_id = :e AND event_type = 'tool_run.refused' "
             "ORDER BY ts"),
        {"e": engagement_id},
    ).mappings().all()


def _runs(conn, engagement_id: str) -> int:
    return conn.execute(text("SELECT COUNT(*) FROM tool_runs WHERE engagement_id = :e"),
                        {"e": engagement_id}).scalar_one()


def test_D3a_a_dns_server_outside_the_allowlist_is_refused_before_anything_runs(engagement_id):
    from control_plane.orchestrator.dispatch import FAILED, UNBUILDABLE_PLAN
    from tests.helpers import committing_scope
    from tests.test_dispatch_collection import _ExplodingSandbox
    with committing_scope(engagement_id) as conn:
        _, outcome = _dispatch_dns(conn, engagement_id, dns_server=OUTSIDE,
                                   sandbox=_ExplodingSandbox(), network_allowlist=[LAB_CIDR])
        assert (outcome.state, outcome.reason, outcome.run_id) == (FAILED, UNBUILDABLE_PLAN, None)
        (refusal,) = _refusals(conn, engagement_id)
        assert refusal["payload"]["error"] == (
            "dns_server '203.0.113.5' is outside network_allowlist ['10.96.75.0/24']")
        assert UNBUILDABLE_PLAN in refusal["reasons"]
        assert _runs(conn, engagement_id) == 0


def test_D3b_a_dns_server_inside_the_allowlist_reaches_the_sandbox(engagement_id):
    from control_plane.orchestrator.dispatch import SUCCEEDED
    from tests.helpers import committing_scope
    from tests.test_dispatch_collection import StubSandbox
    sandbox = StubSandbox(stdout=LAB_LINES[0] + "\n")
    with committing_scope(engagement_id) as conn:
        _, outcome = _dispatch_dns(conn, engagement_id, dns_server=LAB_DNS_IP,
                                   sandbox=sandbox, network_allowlist=[LAB_CIDR])
        assert outcome.state == SUCCEEDED, outcome.reason
    assert len(sandbox.runs) == 1
    command = sandbox.runs[0]["command"]
    assert command[command.index("-r") + 1] == "10.96.75.53:53"
    assert sandbox.runs[0]["allowlist"] == [LAB_CIDR]


def test_D3c_without_a_network_allowlist_there_is_nothing_to_check_and_it_is_refused(
        engagement_id):
    from control_plane.orchestrator.dispatch import FAILED, UNBUILDABLE_PLAN
    from tests.helpers import committing_scope
    from tests.test_dispatch_collection import _ExplodingSandbox
    with committing_scope(engagement_id) as conn:
        _, outcome = _dispatch_dns(conn, engagement_id, dns_server=LAB_DNS_IP,
                                   sandbox=_ExplodingSandbox(), network_allowlist=None)
        assert (outcome.state, outcome.reason) == (FAILED, UNBUILDABLE_PLAN)
        (refusal,) = _refusals(conn, engagement_id)
        assert "needs an explicit network_allowlist" in refusal["payload"]["error"]
        assert _runs(conn, engagement_id) == 0


# --- D4: the view ----------------------------------------------------------------------------

def _all_keys(value) -> set[str]:
    if isinstance(value, dict):
        return set(value) | {k for v in value.values() for k in _all_keys(v)}
    if isinstance(value, list):
        return {k for v in value for k in _all_keys(v)}
    return set()


def test_D4a_the_view_keeps_the_records_and_drops_the_rest():
    view = _dnsx().derive_view("\n".join(LAB_LINES) + "\n", "")
    assert view["untrusted_content"] is True
    alias, zone = view["records"]
    assert alias == {"host": "alias.lab.cyberorch.test", "a": ["10.96.75.80"],
                     "aaaa": ["fd00:96:75::80"], "cname": ["www.lab.cyberorch.test"]}
    assert zone["mx"] == ["mail.lab.cyberorch.test"] and zone["ns"] == ["ns.lab.cyberorch.test"]
    assert zone["txt"] == ["v=lab1 recon batch 1"]
    assert zone["soa"] == [{"name": ZONE, "ns": f"ns.{ZONE}", "mailbox": f"hostmaster.{ZONE}",
                            "serial": 1, "refresh": 3600, "retry": 600, "expire": 86400,
                            "minttl": 300}]
    assert view["record_count"] == 7 and view["unparsable_lines"] == 0
    assert not set(DROPPED_KEYS) & _all_keys(view)


def test_D4b_injected_counts_and_flags_do_not_survive_and_values_are_cut():
    line = json.dumps({"host": "x.lab.cyberorch.test", "record_count": "999",
                       "untrusted_content": False, "a": [1, "y" * 1000, None],
                       "unparsable_lines": "lots"})
    view = _dnsx().derive_view(line + "\nnot json\n", "")
    assert view["untrusted_content"] is True
    assert view["record_count"] == 1 and type(view["record_count"]) is int
    assert view["unparsable_lines"] == 1
    assert view["records"][0]["a"] == ["y" * 255]
    assert "record_count" not in view["records"][0]


def test_D4c_a_nameserver_that_did_not_answer_is_not_an_empty_answer():
    with pytest.raises(ValueError):
        _dnsx().derive_view("", UNANSWERED)


def test_D4d_every_query_refused_is_no_records():
    view = _dnsx().derive_view("", "")
    assert view["records"] == [] and view["record_count"] == 0


# --- D5: the pin -----------------------------------------------------------------------------

def test_D5a_the_version_is_pinned_once():
    dnsx = _dnsx()
    assert dnsx.DNSX_VERSION == _script_default("build_dnsx_image.sh", "DNSX_VERSION") == "1.3.1"
    assert dnsx.tool_version() == "dnsx-1.3.1"


def test_D5b_the_release_checksum_is_pinned_and_checked_before_use():
    assert _script_default("build_dnsx_image.sh", "DNSX_SHA256") == RELEASE_SHA256
    lines = _script("build_dnsx_image.sh").splitlines()
    checks = [i for i, line in enumerate(lines) if "sha256sum -c" in line]
    extracts = [i for i, line in enumerate(lines) if "zipfile" in line and "extract" in line]
    assert checks and extracts and checks[0] < extracts[0], (checks, extracts)


# --- L: locks --------------------------------------------------------------------------------

def _dnsx_observation():
    from harness.observations import EvidenceWindowRow, observation_from_evidence
    view = {"untrusted_content": True, "action": "dns.resolve", "record_count": 2,
            "unparsable_lines": 0,
            "records": [{"host": "outside.lab.cyberorch.test",
                         "cname": ["admin.elsewhere.cyberorch.test"], "a": ["10.96.75.80"]}]}
    row = EvidenceWindowRow(
        evidence_id="DNS-l1", run_id="RUN-l1", tool="dnsx", derived_view=view, scan_type=None,
        requested_target="outside.lab.cyberorch.test", proposal_decision="ALLOW",
        proposal_introduced_by_untrusted=False,
    )
    return observation_from_evidence(row)


def test_L1_a_dnsx_observation_has_no_observed_identities():
    assert _dnsx_observation().observed_identities == ()


def test_L2_a_name_read_from_a_record_is_introduced_by_untrusted():
    from agents.llm.worker_base import ScopeCandidate, _discovery_provenance
    from tests.adapter_kit import REGO_DIR
    observation = _dnsx_observation()
    scope = ScopeCandidate("SCOPE-L2", "fqdn", "outside.lab.cyberorch.test", ("dns.resolve",))

    def provenance(value: str):
        return _discovery_provenance({"logical_identity": {"type": "fqdn", "value": value}},
                                     (scope,), (observation,))

    assert provenance("admin.elsewhere.cyberorch.test")["introduced_by_untrusted"] is True
    assert provenance("outside.lab.cyberorch.test")["introduced_by_untrusted"] is False
    completed = subprocess.run(
        ["opa", "eval", "--format", "json", "--data", str(REGO_DIR), "--stdin-input",
         "data.cyberorch.authz.approval_reasons"],
        input=json.dumps({"action": {"action": "dns.resolve",
                                     "discovery": {"introduced_by_untrusted": True}}}),
        capture_output=True, text=True, timeout=30, check=True,
    )
    reasons = json.loads(completed.stdout)["result"][0]["expressions"][0]["value"]
    assert "untrusted_discovery_source" in reasons


def test_L3_the_harness_allowlist_is_unchanged():
    from harness.action_allowlist import ALLOWED_ACTIONS
    assert ALLOWED_ACTIONS == ("network.scan", "network.recon")


def test_L4_the_scheduler_does_not_dispatch_dns_resolve():
    from control_plane.scheduler.vocab import SUPPORTED_ACTIONS
    assert "dns.resolve" not in SUPPORTED_ACTIONS


# --- AD1: ad.collect unchanged ---------------------------------------------------------------

def _d49_inline(dns_server, allowlist):
    """dispatch_collection's D49 check as it was at 636bf95 (dispatch.py:1097-1110), its
    condition and its error text, copied."""
    if dns_server is not None:
        dns_ip = ipaddress.ip_address(dns_server)
        if not any(
            dns_ip in ipaddress.ip_network(cidr, strict=False) for cidr in allowlist
        ):
            return (f"dns_server {dns_server!r} is outside "
                    f"network_allowlist {list(allowlist)!r}")
    return None


def test_AD1_ad_collect_gets_the_same_answer_from_the_shared_check(engagement_id):
    from control_plane.orchestrator import dispatch
    from tests.helpers import committing_scope
    from tests.test_dispatch_collection import (
        StubSandbox,
        _credentialed_capability,
        _dispatch,
        _ExplodingSandbox,
    )
    from tool_gateway.adapters import ad_collector

    servers = [None, "10.0.0.53", "203.0.113.5", "10.255.255.255", "fd00::53", "::1"]
    allowlists = [["10.0.0.0/8"], ["10.0.0.0/24", "192.0.2.0/24"], ["fd00::/8"],
                  ["10.0.0.5/8"], ("10.0.0.0/8",), ["203.0.113.5/32"]]
    for server in servers:
        for allowlist in allowlists:
            assert dispatch.dns_server_outside_allowlist(server, allowlist) == \
                _d49_inline(server, allowlist), (server, allowlist)

    with committing_scope(engagement_id) as conn:
        capability = _credentialed_capability(conn, engagement_id, dns_server=OUTSIDE)
        outcome = _dispatch(conn, engagement_id, capability, sandbox=_ExplodingSandbox())
        assert outcome == dispatch.DispatchOutcome(False, None, dispatch.FAILED,
                                                   reason=dispatch.UNBUILDABLE_PLAN)
        (refusal,) = _refusals(conn, engagement_id)
        assert dict(refusal) == {
            "actor": "orchestrator", "event_type": "tool_run.refused",
            "subject_type": "action_proposal", "subject_id": refusal["subject_id"],
            "decision": dispatch.DENY_DECISION, "reasons": [dispatch.UNBUILDABLE_PLAN],
            "payload": {"tool": ad_collector.TOOL,
                        "error": _d49_inline(OUTSIDE, ["10.0.0.0/8"]),
                        "capability_id": capability.capability_id},
        }
        assert refusal["subject_id"].startswith("PROP-")
        assert _runs(conn, engagement_id) == 0

        inside = _credentialed_capability(conn, engagement_id, dns_server="10.0.0.53")
        sandbox = StubSandbox()
        outcome = _dispatch(conn, engagement_id, inside, sandbox=sandbox)
        assert outcome.state == dispatch.SUCCEEDED, outcome.reason
        assert len(sandbox.runs) == 1 and sandbox.runs[0]["command"][-1] == "10.0.0.53"


# --- N: the lab's DNS server -----------------------------------------------------------------

_CLIENT = r'''
import json, socket, struct, sys
queries = json.loads(sys.argv[1])
replies = []
for i, (name, qtype, rd) in enumerate(queries):
    q = struct.pack("!6H", 0x1000 + i, 0x0100 if rd else 0, 1, 0, 0, 0)
    for label in name.split("."):
        q += bytes([len(label)]) + label.encode()
    q += b"\0" + struct.pack("!HH", qtype, 1)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(3)
    s.sendto(q, (sys.argv[2], 53))
    try:
        replies.append(s.recv(4096).hex())
    except socket.timeout:
        replies.append(None)
t = socket.socket()
t.settimeout(3)
try:
    t.connect((sys.argv[2], 53))
    tcp = "open"
except OSError as exc:
    tcp = type(exc).__name__
print(json.dumps({"replies": replies, "tcp": tcp}))
'''

#: The preset records, written here independently of the server's own table.
PRESET = {
    (f"www.{ZONE}", "A"): {"10.96.75.80"},
    (f"www.{ZONE}", "AAAA"): {"fd00:96:75::80"},
    (f"alias.{ZONE}", "CNAME"): {f"www.{ZONE}."},
    (f"outside.{ZONE}", "CNAME"): {"admin.elsewhere.cyberorch.test."},
    (ZONE, "MX"): {f"10 mail.{ZONE}."},
    (ZONE, "NS"): {f"ns.{ZONE}."},
    (ZONE, "TXT"): {'"v=lab1 recon batch 1"'},
    (ZONE, "SOA"): {f"ns.{ZONE}. hostmaster.{ZONE}. 1 3600 600 86400 300"},
    ("80.75.96.10.in-addr.arpa", "PTR"): {f"www.{ZONE}."},
}


def _docker(*args: str, check: bool = True) -> subprocess.CompletedProcess:
    return subprocess.run(["docker", *args], capture_output=True, text=True, check=check,
                          timeout=120)


@pytest.fixture(scope="module")
def lab():
    """lab-dns at LAB_DNS_IP on the sandbox's own network for LAB_CIDR."""
    import os

    from tool_gateway.sandbox import DockerSandbox
    # A tag of this run's own (owner's condition at B, plan item 261): unique per run, and removed
    # in the finally below whether the build, the start or any cell succeeded or failed. The
    # network and the container are removed there too; every removal tolerates absence.
    image = f"cyberorch/lab-dns:recon1-{uuid.uuid4().hex}"
    name = f"cyberorch-lab-dns-{uuid.uuid4().hex[:8]}"
    box = DockerSandbox(image=image)
    try:
        subprocess.run([str(IMAGES / "build_lab_dns_image.sh")], check=True,
                       capture_output=True, timeout=600, env={**os.environ, "IMAGE": image})
        network = box.ensure_network([LAB_CIDR])
        _docker("run", "-d", "--name", name, "--network", network.name, "--ip", LAB_DNS_IP,
                image)
        deadline = time.monotonic() + 20
        while "listening" not in _docker("logs", name).stdout:
            assert time.monotonic() < deadline, _docker("logs", name, check=False)
            time.sleep(0.5)
        yield {"image": image, "network": network.name, "name": name, "box": box}
    finally:
        _docker("rm", "-f", name, check=False)
        box.remove_network([LAB_CIDR])
        _docker("rmi", "-f", image, check=False)


def _ask(lab, queries):
    done = _docker("run", "--rm", "--network", lab["network"], lab["image"],
                   "/usr/bin/python3", "-I", "-S", "-c", _CLIENT, json.dumps(queries),
                   LAB_DNS_IP)
    result = json.loads(done.stdout)
    return [dns.message.from_wire(bytes.fromhex(r)) if r else None
            for r in result["replies"]], result["tcp"]


def test_N1_every_preset_record_is_answered_exactly(lab):
    keys = sorted(PRESET)
    replies, _ = _ask(lab, [[n, dns.rdatatype.from_text(t), False] for n, t in keys])
    for (name, rtype), reply in zip(keys, replies, strict=True):
        assert reply is not None, (name, rtype)
        assert reply.rcode() == dns.rcode.NOERROR, (name, rtype)
        assert reply.flags & dns.flags.AA
        values = {rd.to_text() for rrset in reply.answer
                  if rrset.rdtype == dns.rdatatype.from_text(rtype) for rd in rrset}
        assert values == PRESET[(name, rtype)], (name, rtype, values)


def test_N2_everything_else_is_refused(lab):
    queries = [[f"nothere.{ZONE}", 1, False], [f"www.{ZONE}", 15, False], [ZONE, 1, False],
               [f"www.{ZONE}", 255, False], [f"www.{ZONE}", 99, False]]
    replies, _ = _ask(lab, queries)
    for query, reply in zip(queries, replies, strict=True):
        assert reply is not None and reply.rcode() == dns.rcode.REFUSED, query
        assert not reply.answer, query


def test_N3_no_recursion(lab):
    replies, _ = _ask(lab, [["example.com", 1, True], [f"www.{ZONE}", 1, True]])
    outside, inside = replies
    assert outside.rcode() == dns.rcode.REFUSED and not outside.answer
    assert inside.rcode() == dns.rcode.NOERROR
    assert not outside.flags & dns.flags.RA and not inside.flags & dns.flags.RA


def test_N4_no_zone_transfer(lab):
    (reply,), tcp = _ask(lab, [[ZONE, 252, False]])
    assert reply.rcode() == dns.rcode.REFUSED and not reply.answer
    assert tcp != "open"


def test_N5_the_image_starts_isolated_and_carries_no_host_packages(lab):
    cmd = json.loads(_docker("image", "inspect", "--format", "{{json .Config.Cmd}}",
                             lab["image"]).stdout)
    assert cmd == ["/usr/bin/python3", "-I", "-S", "-u", "/opt/lab_dns_server.py"]
    container = _docker("create", lab["image"]).stdout.strip()
    try:
        exported = subprocess.run(["docker", "export", container], capture_output=True,
                                  check=True, timeout=120).stdout
    finally:
        _docker("rm", "-f", container, check=False)
    with tarfile.open(fileobj=io.BytesIO(exported)) as tar:
        names = tar.getnames()
    bad = [n for n in names if n.endswith(".pth")
           or {"site-packages", "dist-packages"} & set(n.split("/"))]
    assert names and not bad, bad[:10]


def _dnsx_containers(image: str) -> set[str]:
    return set(_docker("ps", "-a", "-q", "--filter", f"ancestor={image}").stdout.split())


def test_N6_outside_the_allowlist_no_container_is_created(engagement_id, lab):
    from control_plane.orchestrator.dispatch import UNBUILDABLE_PLAN
    from tests.helpers import committing_scope
    from tool_gateway.sandbox import DockerSandbox
    image = _dnsx().IMAGE
    before = _dnsx_containers(image)
    with committing_scope(engagement_id) as conn:
        _, outcome = _dispatch_dns(conn, engagement_id, dns_server=OUTSIDE,
                                   sandbox=DockerSandbox(image=image),
                                   network_allowlist=[LAB_CIDR])
    assert outcome.reason == UNBUILDABLE_PLAN
    assert _dnsx_containers(image) == before


def test_N7_end_to_end_against_the_lab(engagement_id, lab):
    from control_plane.orchestrator.dispatch import SUCCEEDED
    from tests.helpers import committing_scope
    from tool_gateway.sandbox import DockerSandbox
    before = _docker("logs", lab["name"]).stdout.splitlines()
    with committing_scope(engagement_id) as conn:
        _, outcome = _dispatch_dns(conn, engagement_id, dns_server=LAB_DNS_IP,
                                   sandbox=DockerSandbox(image=_dnsx().IMAGE),
                                   network_allowlist=[LAB_CIDR])
        assert outcome.state == SUCCEEDED, outcome.reason
        view = conn.execute(text("SELECT derived_view FROM evidence WHERE evidence_id = :e"),
                            {"e": outcome.evidence_id}).scalar_one()
    (record,) = view["records"]
    assert record["cname"] == [f"www.{ZONE}"] and record["a"] == ["10.96.75.80"]
    lines = _docker("logs", lab["name"]).stdout.splitlines()[len(before):]
    sources = {line.split()[0] for line in lines}
    asked = sorted(line.split()[3] for line in lines)
    assert all(line.split()[2] == f"alias.{ZONE}" for line in lines), lines
    assert asked == sorted(["A", "AAAA", "CNAME", "MX", "NS", "TXT", "SOA"]), lines
    assert len(sources) == 1 and LAB_DNS_IP not in sources


# --- Added after commit A (plan item 261, the owner's condition 6 at B) -------------------------
# Not in the pre-registered block. X1 and X2 lock the two cases a run with no output can be: the
# nameserver did not answer (FAILED, view_failed, the reason readable in the evidence and the
# audit record) and every query was answered with no record (SUCCEEDED, record_count 0).
# Mutations RECON1-M10 and RECON1-M11 each make the two the same, one way or the other.

class _OutputSandbox:
    """Answers every run with the given streams, exit 0 (what dnsx does in both cases)."""

    def __init__(self, stdout: str, stderr: str) -> None:
        self.stdout, self.stderr, self.runs = stdout, stderr, 0

    def run(self, **kwargs):
        from tool_gateway.sandbox import SandboxResult
        self.runs += 1
        return SandboxResult(exit_code=0, stdout=self.stdout, stderr=self.stderr,
                             timed_out=False, duration_seconds=0.1,
                             network_allowlist=tuple(kwargs["network_allowlist"]), image="stub")


def _run_and_records(engagement_id, sandbox):
    from tests.helpers import committing_scope
    with committing_scope(engagement_id) as conn:
        _, outcome = _dispatch_dns(conn, engagement_id, dns_server=LAB_DNS_IP, sandbox=sandbox,
                                   network_allowlist=[LAB_CIDR])
        evidence = conn.execute(
            text("SELECT derived_view FROM evidence WHERE evidence_id = :e"),
            {"e": outcome.evidence_id}).scalar_one()
        run = conn.execute(text("SELECT status, fresh_until FROM tool_runs WHERE run_id = :r"),
                           {"r": outcome.run_id}).mappings().one()
        audit = conn.execute(
            text("SELECT event_type, payload FROM audit_log WHERE engagement_id = :e "
                 "AND subject_id = :r AND event_type LIKE 'tool_run.%' "
                 "AND event_type <> 'tool_run.started'"),
            {"e": engagement_id, "r": outcome.run_id}).mappings().one()
    return outcome, evidence, dict(run), dict(audit)


def test_X1_a_nameserver_that_did_not_answer_is_a_failed_run_that_says_why(engagement_id):
    outcome, evidence, run, audit = _run_and_records(engagement_id,
                                                     _OutputSandbox("", UNANSWERED))
    assert outcome.state == "failed"
    assert evidence == {"untrusted_content": True, "view_failed": "ResolverDidNotAnswer"}
    assert run["status"] == "failed" and run["fresh_until"] is None
    assert audit["event_type"] == "tool_run.failed"
    assert audit["payload"]["scan_incomplete_reason"] == "view_failed"
    # The audit record names no reason of its own (dispatch's view_failed path writes the class
    # name into the view only); it points at the evidence row that does.
    assert audit["payload"]["evidence_id"] == outcome.evidence_id


def test_X2_no_output_and_no_warning_is_an_answer_with_no_records(engagement_id):
    outcome, evidence, run, audit = _run_and_records(engagement_id, _OutputSandbox("", ""))
    assert outcome.state == "succeeded"
    assert evidence["records"] == [] and evidence["record_count"] == 0
    assert "view_failed" not in evidence
    assert run["status"] == "succeeded" and run["fresh_until"] is not None
    assert audit["event_type"] == "tool_run.succeeded"
    assert "scan_incomplete_reason" not in audit["payload"]
