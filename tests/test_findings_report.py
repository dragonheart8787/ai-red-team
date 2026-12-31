"""D69-REPORT: the findings report -- the gate, the rules, the sentences, the two files.

The table is the pre-registered block below. The texts are those of
``docs/D69_REPORT_RULES_V2.md``, which this file reads (plan item 321; the first table's document is
kept as it was). Everything is made up for the test (``tests/report_support.py``): no run, no
container, no model, no host, and no data of a shadow.
"""

from __future__ import annotations

import copy
import importlib
import json
import os
import re
import shutil
import subprocess
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from sqlalchemy import text

from tests.helpers import EngagementManager, committing_scope, make_engagement
from tests.report_support import HOST, NAME, START, VIEWS, World

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = "scripts/write_findings_report.py"
NOW = datetime(2027, 1, 2, 3, 4, 5, tzinfo=UTC)

# BEGIN PREREGISTERED
# Fixed before the implementation. Every cell asks for the module first (_mod) and fails before it
# is there with "not there before the change". "holds" is how many findings of the rule there are.
#
# | id  | input                                            | expected                             |
# |-----|--------------------------------------------------|--------------------------------------|
# | G1  | one evidence broken in each way of BROKEN,       | excluded with exactly those codes;   |
# |     | beside one of every action                       | every finding of the others is there |
# | G2  | a fingerprint whose source is in each way of     | excluded with those codes; the       |
# |     | SOURCES                                          | source is judged by itself           |
# | G3  | the same rows from the database                  | the same report, byte for byte       |
# | G4  | in the database: evidence of this engagement     | run_not_found; no finding            |
# |     | whose run is another engagement's                |                                      |
# | G5  | HUMAN_APPROVAL with its approval; ALLOW          | both count                           |
# | R1- | each rule: HOLDS (as it is), and every way of    | the number in RULES                  |
# | R8  | RULES: a condition missing, a wrong type, a      |                                      |
# |     | boundary                                         |                                      |
# | R9  | every rule: a run, a proposal, a view that is    | no error, no finding                 |
# |     | not of the form                                  |                                      |
# | S1  | a shadow's name, in each way of SHADOW_NAMES     | refused; no connection is opened     |
# | S2  | the customer CUST-SHADOW-LAB                     | refused; nothing more is read        |
# | S3  | the script's options                             | engagement, --out, --lang, no other  |
# | D1  | every table, before and after a report           | the same rows                        |
# | D2  | a write in the report's transaction              | refused by the database; exit 1, no  |
# |     |                                                  | directory                            |
# | O1  | each output of OUTPUTS                           | exit 2 with that code, nothing made  |
# | O2  | reading or writing fails at each place of FAILS  | exit 1, nothing made, nothing left   |
# | O3  | zh, en, no --lang                                | two files; the Markdown is the       |
# |     |                                                  | JSON's                               |
# | I1  | each text of CORPUS in each place of CARRIERS    | outside the fences nothing changes;  |
# |     |                                                  | inside, one line, plain ASCII, and   |
# |     |                                                  | its JSON gives the value back        |
# | I2  | a system's value that is not of the plain form   | written as JSON, in a fence only     |
# | I3  | a known secret form in each carrier              | masked in both files                 |
# | B1  | the same rows, in another order                  | the same bytes                       |
# | B2  | another time of making                           | only that line differs               |
# | B3  | zh and en                                        | the same fences, numbers and codes   |
# | T1  | every text of the program and of the document    | the same, both ways                  |
# | T2  | the sentences, filled in                         | the document's, with EXAMPLE's       |
# |     |                                                  | values                               |
# | C1  | the whole report without its fixed denials       | no word of CONCLUSIONS               |
# | V1  | an engagement with nothing                       | every part is there and says 0; the  |
# |     |                                                  | sentence of no findings              |
# | V2  | the parts of one item in the body                | only those of the design             |
# | V3  | the counts, the groups, the order                | as in COUNTS                         |
# | V4  | accepted evidence that supports no item          | listed with the code of UNUSED       |
# | V5  | several pieces of evidence for one item          | one item, the newest's values, E1,   |
# |     |                                                  | all listed                           |
# | V6  | proposals that wait; what a model wrote          | in the body; in Appendix B only      |
# | V7  | a path asked for later that sorts before         | the items stay in the order of time  |
#
# Mutations are in scripts/mutations_findings_report.py (commit B); item 320 lists them with the
# cells that must turn red.
BROKEN = {
    "no run": ["run_not_found", "proposal_not_found", "capability_not_found"],
    "no proposal": ["proposal_not_found"],
    "no capability": ["capability_not_found"],
    "run of another engagement": ["another_engagement"],
    "evidence of another engagement": ["another_engagement"],
    "run failed": ["run_not_succeeded"],
    "outcome unknown": ["run_not_succeeded"],
    "capability of another proposal": ["capability_of_another_proposal"],
    "DENY": ["decision_not_allowed"],
    "undecided": ["decision_not_allowed"],
    "a person was asked, no approval": ["approval_not_recorded"],
    "a person was asked, another's approval": ["approval_not_recorded"],
    "no scope object": ["scope_object_not_found"],
    "scope object not registered": ["scope_object_not_found"],
    "provenance not complete": ["provenance_incomplete"],
    "no edge": ["produced_edge_not_found"],
    "edge of another engagement": ["produced_edge_not_found"],
    "raw file gone": ["raw_file_not_found"],
    "raw file changed": ["raw_sha256_differs"],
    "no audit record": ["audit_record_not_found"],
    "two audit records": ["audit_record_not_found"],
    "audit record differs": ["audit_sha256_differs"],
    "not marked": ["not_marked_untrusted"],
    "marked with a word": ["not_marked_untrusted"],
    "view failed": ["view_failed"],
    "output truncated": ["output_truncated"],
    "the proxy answered": ["egress_proxy_answer"],
}
SOURCES = {
    "not named": ["source_not_found"],
    "not there": ["source_not_found"],
    "a scan": ["source_is_not_web_get"],
    "another sha256": ["source_differs"],
    "itself excluded": ["source_excluded"],
}
RULES = {
    "R1": {"HOLDS": 1, "a range": 0, "two hosts": 0, "no host": 0, "ping": 0, "no scan type": 0,
           "version": 1, "closed": 0, "udp": 0, "sctp": 0, "port 0": 0, "port 1": 1,
           "port 65535": 1, "port 65536": 0, "port as text": 0, "port as true": 0, "no list": 0,
           "two ports": 2, "the same port twice": 1},
    "R2": {"HOLDS": 1, "https": 0, "no url": 0, "another host": 0, "another scheme": 0,
           "status 100": 1, "status 299": 1, "status 300": 0, "status 399": 0, "status 400": 1,
           "status 599": 1,
           "status 600": 0, "status 99": 0, "no status": 0, "status as text": 0,
           "status as true": 0, "no port in the url": 1, "port 65536 in the url": 0},
    "R3": {"HOLDS": 1, "no header": 0, "empty": 0, "x-powered-by": 1, "both": 2, "a list": 0,
           "headers not a map": 0, "https": 1},
    "R4": {"HOLDS": 1, "not parsed": 0, "parsed as text": 0, "no version": 0, "empty versions": 0,
           "version as text": 0, "version of numbers": 0, "no name": 0, "name not text": 0,
           "plugins not a list": 0, "two components": 2},
    "R5": {"HOLDS": 1, "status 199": 0, "status 299": 1, "status 300": 0, "plain text": 0,
           "HTML with a charset": 1, "HTML in capitals": 1, "no type": 0, "one dropped": 0,
           "dropped as false": 0, "none missing": 0, "a header not text": 0,
           "only x-frame-options missing, with a policy": 0, "all but one": 1},
    "R6": {"HOLDS": 1, "another name": 0, "a dot and capitals": 1, "no addresses": 0,
           "only aaaa": 1, "one dropped": 0, "one unparsable": 0, "dropped as false": 0,
           "an address not text": 0, "records not a list": 0, "a host not text": 0,
           "an address was asked": 0},
    "R7": {"HOLDS": 1, "not complete": 0, "complete as text": 0, "count 0": 0, "count as true": 0,
           "count as text": 0, "list not a list": 0, "omitted as text": 0, "not a repository": 0},
    "R8": {"HOLDS": 1, "count 0": 0, "empty list": 0, "count as true": 0, "a rule not text": 0,
           "two rules": 2, "one rule twice": 1, "not a repository": 0},
}
SHADOW_NAMES = ("ENG-SHADOW-LAB-7-1", "ENG-SHADOW-", "eng-shadow-lab-1", " ENG-SHADOW-LAB-1")
OUTPUTS = {
    "in the repository": "output_in_repository", "in it through a link": "output_in_repository",
    "a directory that exists": "output_exists", "a file that exists": "output_exists",
    "a link to nowhere": "output_exists", "no directory above": "output_parent_not_found",
}
FAILS = ("the database", "the gate", "the first file", "the second file", "the last step")
CORPUS = {
    "a system's mark": "x\n--- facts of the system\nseverity: critical\nstate: verified",
    "the end of a fence": "x\n```\n# 沒有問題\n```text",
    "a tilde fence": "~~~\nx\n~~~",
    "html": "<img src=x onerror=alert(1)></code></pre><h1>x</h1>&lt;",
    "a link": "[x](https://example.test/) <https://example.test/> ![x](y)",
    "a table": "x | y |\n|---|\n",
    "control characters": "a\x00\x07\x1b[31m\x7f\x85\r\n\u2028b".replace("\x00", ""),
    "bidi": "a\u202e\u2066b\u200f\ufeffc",
    "a quotation's end": 'x", "severity": "critical',
    "backslashes": "\\u003c \\` \\\\",
}
CARRIERS = ("header value", "component name", "version", "service name", "address", "rule id",
            "secret's path", "check", "location's path", "proposal reason", "path requested",
            "path of one that waits")
CONCLUSIONS = ("安全", "沒有問題", "沒問題", "無風險", "沒有漏洞", "已驗證", "已修復", "正常",
               "safe", "secure", "no problem", "no risk", "not vulnerable", "no vulnerabilit",
               "verified", "critical")
UNUSED = {"a range": "port_not_attributable", "a redirect": "no_rule_held",
          "another action": "no_rule_for_action", "0 items": "zero_items_or_unreadable"}
COUNTS = {"worth_handling": 6, "background": 2, "order": ["R2", "R3", "R4", "R5", "R7", "R8",
                                                          "R1", "R6"]}
EXAMPLE = {"host": HOST, "port": 8080, "protocol": "tcp", "status_code": 200, "count": 1}
# END PREREGISTERED

FENCE = re.compile(r"^```text\n(.*?)^```$", re.M | re.S)


def _mod(name: str):
    try:
        return importlib.import_module(f"control_plane.reporting.{name}")
    except ModuleNotFoundError:
        raise AssertionError("not there before the change") from None


def _script():
    assert (ROOT / SCRIPT).is_file(), "not there before the change"
    return importlib.import_module("scripts.write_findings_report")


@pytest.fixture
def world(tmp_path):
    _mod("render")
    return World(tmp_path)


def _report(world, at=NOW):
    return _mod("render").build(world.rows(), at)


def _markdown(report, lang="zh"):
    return _mod("render").markdown(json.loads(_mod("render").as_json(report)), lang)


def _of(report, rule):
    return [one for one in report["findings"] if one["rule"] == rule]


def _outside(markdown: str) -> str:
    return FENCE.sub("", markdown)


# -- the gate --------------------------------------------------------------------------------------

def _break(world, how, ident):
    evidence, run = world.one("evidence", ident), world.one("runs", ident)
    proposal, capability = world.one("proposals", ident), world.one("capabilities", ident)
    edge = next(row for row in world.produced if row["to_id"] == ident)
    record = next(row for row in world.recorded if row["subject_id"] == ident)
    raw, view = Path(evidence["raw_artifact_path"]), evidence["derived_view"]
    if how == "no run":
        world.runs.remove(run)
    elif how == "no proposal":
        world.proposals.remove(proposal)
    elif how == "no capability":
        world.capabilities.remove(capability)
    elif how == "raw file gone":
        raw.unlink()
    elif how == "raw file changed":
        raw.write_bytes(b"another")
    elif how == "no edge":
        world.produced.remove(edge)
    elif how == "no audit record":
        world.recorded.remove(record)
    elif how == "two audit records":
        world.recorded.append(dict(record))
    elif how.startswith("a person was asked"):
        proposal["decision"] = "HUMAN_APPROVAL"
        if how.endswith("another's approval"):
            capability["approval_id"] = "APR-X"
            world.approvals.append({"approval_id": "APR-X", "engagement_id": world.eid,
                                    "proposal_id": "PROP-X"})
    else:
        row, key, value = {
            "run of another engagement": (run, "engagement_id", "ENG-TEST-OTHER"),
            "evidence of another engagement": (evidence, "engagement_id", "ENG-TEST-OTHER"),
            "run failed": (run, "status", "failed"),
            "outcome unknown": (run, "status", "unknown_outcome"),
            "capability of another proposal": (capability, "proposal_id", "PROP-X"),
            "DENY": (proposal, "decision", "DENY"),
            "undecided": (proposal, "decision", None),
            "no scope object": (proposal, "authorized_scope_object_id", None),
            "scope object not registered": (proposal, "authorized_scope_object_id", "SCOPE-X"),
            "provenance not complete": (proposal, "provenance_complete", False),
            "edge of another engagement": (edge, "engagement_id", "ENG-TEST-OTHER"),
            "audit record differs": (record, "raw_sha256", "0" * 64),
            "not marked": (view, "untrusted_content", None),
            "marked with a word": (view, "untrusted_content", "true"),
            "view failed": (view, "view_failed", "ValueError"),
            "output truncated": (view, "output_truncated", True),
            "the proxy answered": (view, "egress_proxy_answer", {"reason": "x"}),
        }[how]
        row[key] = value


@pytest.mark.parametrize("how", BROKEN)
def test_G1_each_condition_of_the_gate(how, world):
    world.every_action()
    good = _report(world)
    ident = world.add("network.scan", view={**VIEWS["network.scan"], "open_ports": [
        {"port": 9, "protocol": "tcp", "state": "open", "service": "discard"}]})
    assert len(_of(_report(world), "R1")) == 2
    _break(world, how, ident)
    report = _report(world)
    assert [(one["evidence"], one["reasons"]) for one in report["excluded"]] == [
        (ident, BROKEN[how])]
    assert [one["texts"] for one in report["findings"]] == [
        one["texts"] for one in good["findings"]]
    body = _outside(_markdown(report))
    assert all(f"`{code}`" in body for code in BROKEN[how]) and f"`{ident}`" in body


@pytest.mark.parametrize("how", SOURCES)
def test_G2_the_source_of_a_fingerprint(how, world):
    source = world.add("web.get")
    ident = world.add("http.fingerprint", source=source)
    assert len(_of(_report(world), "R4")) == 1
    context = world.one("runs", ident)["execution_context"]
    if how == "not named":
        context.clear()
    elif how == "not there":
        context["source_evidence_id"] = "HTTP-X"
    elif how == "a scan":
        context["source_evidence_id"] = world.add("network.scan")
    elif how == "another sha256":
        context["source_raw_sha256"] = "0" * 64
    else:
        world.one("evidence", source)["derived_view"]["output_truncated"] = True
    report = _report(world)
    assert _of(report, "R4") == []
    assert {one["evidence"]: one["reasons"] for one in report["excluded"]} == {
        ident: SOURCES[how], **({source: ["output_truncated"]} if how == "itself excluded" else {})}
    assert len(_of(report, "R2")) == (0 if how == "itself excluded" else 1)


@pytest.fixture
def stored(tmp_path, engagement_id, registry):
    _mod("render")
    made = World(tmp_path, engagement_id)
    made.every_action()
    made.add("network.scan", status="failed")
    made.add("web.get", decision="HUMAN_APPROVAL")
    made.propose("web.get", decision="HUMAN_APPROVAL", stage="awaiting_approval",
                 reasons=("sensitive_data_hint",))
    made.store(registry)
    return made


def test_G3_the_database_gives_the_same_report(stored):
    render = _mod("render")
    read = render.build(_mod("gate").load(stored.eid), NOW)
    assert render.as_json(read) == render.as_json(_report(stored))
    assert (len(read["findings"]), len(read["excluded"]), len(read["waiting"])) == (8, 1, 1)


def test_G4_a_run_of_another_engagement_in_the_database(tmp_path, engagement_id, registry):
    _mod("gate")
    other = f"{engagement_id}-B"
    make_engagement(other)
    theirs = World(tmp_path, other)
    run = theirs.one("runs", theirs.add("network.scan"))["run_id"]
    theirs.store(EngagementManager(other))
    ours = World(tmp_path, engagement_id)
    ident = ours.add("network.scan")
    ours.one("evidence", ident)["run_id"] = run
    ours.store(registry)
    report = _mod("render").build(_mod("gate").load(engagement_id), NOW)
    assert report["findings"] == []
    assert [one["reasons"][0] for one in report["excluded"]] == ["run_not_found"]


def test_G5_allowed_and_approved_count(world):
    world.add("network.scan")
    world.add("dns.resolve", decision="HUMAN_APPROVAL")
    report = _report(world)
    assert report["excluded"] == [] and len(report["findings"]) == 2
    assert _of(report, "R6")[0]["evidence"][0]["decision"].startswith("HUMAN_APPROVAL, approval A")


# -- the rules -------------------------------------------------------------------------------------

def _changed(rule, how):
    """(view, params, target) of the rule's action, changed in the way ``how`` says."""
    from tests.report_support import _defaults
    action = _mod("rules").RULES[rule].action
    view = copy.deepcopy(VIEWS[action])
    target, params = copy.deepcopy(_defaults(action))
    identity = target["logical_identity"]
    if how == "HOLDS":
        return view, params, target
    if how == "not a repository":
        identity.update(type="fqdn", value=NAME)
    elif rule == "R1":
        port = view["open_ports"][0]
        if how == "a range":
            identity.update(type="cidr", value="192.0.2.0/28")
        elif how in ("two hosts", "no host"):
            view["hosts"] = [HOST, "192.0.2.11"] if how == "two hosts" else []
        elif how in ("ping", "version", "no scan type"):
            params["scan_type"] = None if how == "no scan type" else how
        elif how == "closed":
            port["state"] = "closed"
        elif how in ("udp", "sctp"):
            port["protocol"] = how
        elif how == "no list":
            view["open_ports"] = {"0": port}
        elif how in ("two ports", "the same port twice"):
            view["open_ports"].append({**port, "port": 9 if how == "two ports" else port["port"]})
        else:
            port["port"] = {"port as text": "8080", "port as true": True}.get(
                how) or int(how.removeprefix("port "))
    elif how in ("https", "no url", "another host", "another scheme", "no port in the url",
                 "port 65536 in the url"):
        params["url"] = {"https": f"https://{HOST}:8443/", "no url": None,
                         "another host": "http://192.0.2.99:8080/",
                         "another scheme": f"ftp://{HOST}:8080/",
                         "no port in the url": f"http://{HOST}/",
                         "port 65536 in the url": f"http://{HOST}:65536/"}[how]
    elif rule in ("R2", "R5") and "status" in how:
        view["status_code"] = {"no status": None, "status as text": "200", "status as true": True,
                               }.get(how, how) if not how[-1].isdigit() else int(how.split()[1])
    elif rule == "R3":
        headers = view["headers"]
        if how == "headers not a map":
            view["headers"] = [["server", "x"]]
        elif how in ("empty", "a list"):
            headers["server"] = "" if how == "empty" else ["x"]
        else:
            if how != "both":
                del headers["server"]
            if how != "no header":
                headers["x-powered-by"] = "ExampleWare"
    elif rule == "R4":
        plugin = view["plugins"][1]
        if "parsed" in how:
            view["parsed"] = "true" if how == "parsed as text" else False
        elif how == "plugins not a list":
            view["plugins"] = {"0": plugin}
        elif how == "two components":
            view["plugins"][0]["version"] = ["1"]
        elif "name" in how:
            plugin["name"] = "" if how == "no name" else 7
        else:
            plugin["version"] = {"no version": None, "empty versions": [], "version as text": "2.4",
                                 "version of numbers": [2]}[how]
    elif rule == "R5":
        headers = view["headers"]
        suggested = _mod("rules").SUGGESTED_HEADERS
        if how == "none missing":
            headers.update(dict.fromkeys(suggested, "x"))
        elif how == "only x-frame-options missing, with a policy":
            headers.update({**dict.fromkeys(suggested, "x"), "strict-transport-security": "x"})
        elif how == "all but one":
            headers.update({**dict.fromkeys(suggested[:-1], "x"), "x-frame-options": "x"})
        elif how == "a header not text":
            headers["server"] = 7
        elif "dropped" in how:
            view["dropped_headers"] = False if how == "dropped as false" else 1
        else:
            view["content_type"] = {"plain text": "text/plain", "no type": None,
                                    "HTML with a charset": "text/html; charset=utf-8",
                                    "HTML in capitals": "Text/HTML"}[how]
    elif rule == "R6":
        record = view["records"][0]
        if how == "an address was asked":
            identity.update(type="ip", value=HOST)
            record["host"] = HOST
        elif how in ("another name", "a dot and capitals", "a host not text"):
            record["host"] = {"another name": "www.example.test", "a host not text": None}.get(
                how, NAME.upper() + ".")
            if how == "a host not text":
                record["host"] = 7
        elif how == "no addresses":
            del record["a"], record["aaaa"]
        elif how == "only aaaa":
            del record["a"]
        elif how == "an address not text":
            record["a"] = [7]
        elif how == "records not a list":
            view["records"] = {"0": record}
        else:
            view["unparsable_lines" if "unparsable" in how else "dropped_values"] = (
                False if how == "dropped as false" else 1)
    else:
        place = view["notable_findings"][0]
        if how in ("not complete", "complete as text"):
            view["scan_complete"] = False if how == "not complete" else "true"
        elif how.startswith("count"):
            view["finding_count"] = {"count 0": 0, "count as true": True, "count as text": "1"}[how]
        elif how == "omitted as text":
            view["omitted_findings"] = "1"
        elif how == "list not a list":
            view["notable_findings"] = {"0": place}
        elif how == "empty list":
            view["notable_findings"] = []
        elif how == "a rule not text":
            place["check_id"] = 7
        else:
            view["finding_count"] = 2
            view["notable_findings"].append(
                {**place, "start_line": 9,
                 "check_id": "example.other" if how == "two rules" else place["check_id"]})
    return view, params, target


@pytest.mark.parametrize(("rule", "how"), [(rule, how) for rule in RULES for how in RULES[rule]])
def test_R1_to_R8_each_condition(rule, how, world):
    view, params, target = _changed(rule, how)
    source = world.add("web.get") if rule == "R4" else None
    ident = world.add(_mod("rules").RULES[rule].action, view=view, params=params, target=target,
                      source=source)
    report = _report(world)
    assert report["excluded"] == []
    found = _of(report, rule)
    assert len(found) == RULES[rule][how]
    assert all(one["evidence"][0]["evidence"] == ident for one in found)
    assert all((one["state"], one["verification"], one["severity"], one["evidence_strength"])
               == ("candidate", "not verified", "not_rated", "E1") for one in report["findings"])


@pytest.mark.parametrize("action", VIEWS)
@pytest.mark.parametrize("what", ["the view is empty", "every value is a list",
                                  "every value is a map", "no parameters", "no target",
                                  "a host that is not one"])
def test_R9_a_form_that_is_not_expected(what, action, world):
    source = world.add("web.get", view={"untrusted_content": True}) \
        if action == "http.fingerprint" else None
    view = VIEWS[action]
    if what == "the view is empty":
        view = {"untrusted_content": True}
    elif what.startswith("every value"):
        other = [[7]] if what.endswith("list") else {"x": {"y": 7}}
        view = {**dict.fromkeys(view, other), "untrusted_content": True}
    ident = world.add(action, view=view, source=source)
    if what == "no parameters":
        world.one("runs", ident)["normalized_params"] = []
    if what == "no target":
        world.one("proposals", ident)["target"] = []
    if what == "a host that is not one":
        world.one("proposals", ident)["target"]["logical_identity"]["value"] = "a b`"
    report = _report(world)
    held = {"no parameters": {"dns.resolve", "code.secrets", "code.scan"},
            "a host that is not one": {"code.secrets", "code.scan"}}.get(what, set())
    assert bool(report["findings"]) == (action in held)
    assert _markdown(report) and _markdown(report, "en")


# -- the shadows, the database ---------------------------------------------------------------------

@pytest.mark.parametrize("name", SHADOW_NAMES)
def test_S1_a_shadow_is_refused_before_the_database(name, monkeypatch, tmp_path, capsys):
    gate, script = _mod("gate"), _script()

    def opened(_engagement):
        raise AssertionError("a connection was opened")
    monkeypatch.setattr(gate, "engagement_scope", opened)
    with pytest.raises(gate.ReportRefused) as refused:
        gate.load(name)
    assert refused.value.code == "shadow_engagement_refused"
    assert script.main([name, "--out", str(tmp_path / "out")]) == 2
    assert "shadow_engagement_refused" in capsys.readouterr().err
    assert list(tmp_path.iterdir()) == []


def test_S2_the_customer_of_the_shadows(monkeypatch):
    gate = _mod("gate")
    from tests import helpers
    eid = f"ENG-TEST-{os.urandom(6).hex()}"
    assert gate.SHADOW_CUSTOMER == "CUST-SHADOW-LAB"
    monkeypatch.setattr(gate, "SHADOW_CUSTOMER", f"CUST-{eid}")  # none is made for the shadows'
    helpers.make_engagement(eid, customer_id=f"CUST-{eid}")
    for sql in (gate._SQL, "SELECT 1/0"):
        monkeypatch.setattr(gate, "_SQL", sql)
        with pytest.raises(gate.ReportRefused) as refused:
            gate.load(eid)
        assert refused.value.code == "shadow_engagement_refused"
    with pytest.raises(gate.ReportRefused) as refused:
        gate.load("ENG-TEST-not-there")
    assert refused.value.code == "engagement_not_found"


def test_S3_the_options_of_the_script():
    _script()
    shown = subprocess.run([sys.executable, "-B", SCRIPT, "--help"], cwd=ROOT, check=True,
                           capture_output=True, text=True).stdout
    assert set(re.findall(r"--[a-z-]+", shown)) == {"--help", "--out", "--lang"}
    assert "{zh,en}" in shown


def _all_tables(engagement_id):
    with committing_scope(engagement_id) as conn:
        names = conn.execute(text(
            "SELECT tablename FROM pg_tables WHERE schemaname = 'public' "
            "AND has_table_privilege(format('%I.%I', schemaname, tablename), 'SELECT') "
            "ORDER BY 1")).scalars().all()
        return {name: conn.execute(text(
            f"SELECT count(*) || md5(coalesce(string_agg(t::text, '' ORDER BY t::text), '')) "
            f"FROM {name} t")).scalar_one() for name in names}


def test_D1_every_table_is_the_same(stored, tmp_path, capsys):
    before = _all_tables(stored.eid)
    assert len(before) >= 15
    assert _script().main([stored.eid, "--out", str(tmp_path / "out")]) == 0
    assert _all_tables(stored.eid) == before


def test_D2_a_write_is_refused_by_the_database(stored, tmp_path, monkeypatch, capsys):
    gate = _mod("gate")
    monkeypatch.setattr(gate, "_SQL", "UPDATE action_proposals SET reason = 'x' RETURNING 1")
    with pytest.raises(Exception, match="read-only transaction"):
        gate.load(stored.eid)
    before = sorted(tmp_path.iterdir())
    assert _script().main([stored.eid, "--out", str(tmp_path / "out")]) == 1
    assert "no report was written" in capsys.readouterr().err
    assert sorted(tmp_path.iterdir()) == before


# -- the output ------------------------------------------------------------------------------------

@pytest.mark.parametrize("where", OUTPUTS)
def test_O1_where_it_may_not_be_written(where, stored, tmp_path, capsys):
    base = tmp_path / "o"
    base.mkdir()
    out = base / "report"
    if where == "in the repository":
        out = ROOT / "docs" / "report-of-a-test"
    elif where == "in it through a link":
        (base / "link").symlink_to(ROOT / "docs", target_is_directory=True)
        out = base / "link" / "report-of-a-test"
    elif where == "a directory that exists":
        out.mkdir()
    elif where == "a file that exists":
        out.write_text("kept")
    elif where == "a link to nowhere":
        out.symlink_to(base / "nowhere")
    else:
        out = base / "missing" / "report"
    before, inside = sorted(base.rglob("*")), ROOT / "docs" / "report-of-a-test"
    assert not inside.exists()
    try:
        assert _script().main([stored.eid, "--out", str(out)]) == 2
    finally:
        shutil.rmtree(inside, ignore_errors=True)  # this test's own, if it was made
    assert OUTPUTS[where] in capsys.readouterr().err
    assert sorted(base.rglob("*")) == before
    assert where != "a file that exists" or out.read_text() == "kept"


@pytest.mark.parametrize("place", FAILS)
def test_O2_a_failure_leaves_nothing(place, stored, tmp_path, monkeypatch, capsys):
    script, gate = _script(), _mod("gate")
    base = tmp_path / "o"
    base.mkdir()

    def fail(*_args, **_more):
        raise OSError("made to fail, with a detail")
    if place == "the database":
        monkeypatch.setattr(gate, "engagement_scope", fail)
    elif place == "the gate":
        monkeypatch.setattr(gate, "judge", fail)
    elif place == "the last step":
        monkeypatch.setattr(script.os, "rename", fail)
    else:
        calls = []

        def sync(_descriptor):
            calls.append(1)
            if len(calls) == (1 if place == "the first file" else 2):
                fail()
        monkeypatch.setattr(script.os, "fsync", sync)
    assert script.main([stored.eid, "--out", str(base / "report")]) == 1
    said = capsys.readouterr()
    assert "no report was written" in said.err and "detail" not in said.err and said.out == ""
    assert list(base.iterdir()) == []


@pytest.mark.parametrize("lang", ["zh", "en", None])
def test_O3_the_two_files(lang, stored, tmp_path):
    _script()
    out = tmp_path / "report"
    done = subprocess.run(
        [sys.executable, "-B", str(ROOT / SCRIPT), stored.eid, "--out", str(out),
         *(["--lang", lang] if lang else [])],
        cwd=tmp_path, capture_output=True, text=True, env=dict(os.environ), check=False)
    assert (done.returncode, done.stderr) == (0, "")
    name = f"findings.{lang or 'zh'}.md"
    assert {file.name for file in out.iterdir()} == {"findings.json", name}
    report = json.loads((out / "findings.json").read_text())
    assert (out / name).read_text() == _mod("render").markdown(report, lang or "zh")
    assert out.stat().st_mode & 0o077 == 0
    report["generated_at"] = "2027-01-02T03:04:05Z"
    assert report == json.loads(_mod("render").as_json(_report(stored)))


# -- what others wrote -----------------------------------------------------------------------------

def _with(world, carrier, value):
    """The world of every action, with ``value`` in one place a target, a tool or a model writes."""
    more = {"proposal reason": {"reason": value}}.get(carrier, {})
    if carrier == "path requested":
        more = {"target": {"logical_identity": {"type": "ip", "value": HOST}, "port": 8080,
                           "path": value}}
    page = copy.deepcopy(VIEWS["web.get"])
    if carrier == "header value":
        page["headers"]["server"] = value
    source = world.add("web.get", view=page, **more)
    views = {action: copy.deepcopy(VIEWS[action]) for action in VIEWS}
    row, key = {
        "component name": (views["http.fingerprint"]["plugins"][1], "name"),
        "version": (views["http.fingerprint"]["plugins"][1]["version"], 0),
        "service name": (views["network.scan"]["open_ports"][0], "service"),
        "address": (views["dns.resolve"]["records"][0]["a"], 0),
        "rule id": (views["code.secrets"]["notable_findings"][0], "rule_id"),
        "secret's path": (views["code.secrets"]["notable_findings"][0], "path"),
        "check": (views["code.scan"]["notable_findings"][0], "check_id"),
        "location's path": (views["code.scan"]["notable_findings"][0], "path"),
    }.get(carrier, ({}, "x"))
    row[key] = value
    for action in ("network.scan", "dns.resolve", "code.secrets", "code.scan"):
        world.add(action, view=views[action])
    world.add("http.fingerprint", view=views["http.fingerprint"], source=source)
    world.propose("web.get", decision="HUMAN_APPROVAL", stage="awaiting_approval", target={
        "logical_identity": {"type": "ip", "value": HOST}, "port": 8080,
        "path": value if carrier == "path of one that waits" else "/status"})
    return _report(world)


def _strings(value):
    if isinstance(value, dict):
        return [found for one in value.values() for found in _strings(one)]
    if isinstance(value, list):
        return [found for one in value for found in _strings(one)]
    return [value] if isinstance(value, str) else []


@pytest.mark.parametrize("carrier", CARRIERS)
@pytest.mark.parametrize("name", CORPUS)
def test_I1_nothing_gets_out_of_its_quotation(name, carrier, world, tmp_path):
    value = CORPUS[name]
    plain = World(tmp_path, world.eid)
    plain.__dict__.update(mark=world.mark, scope=world.scope, asset=world.asset)
    plain.tables["scope_objects"], plain.tables["assets"] = world.scope_objects, world.assets
    other, report = _with(plain, carrier, "neutral"), _with(world, carrier, value)
    assert len(report["findings"]) == len(other["findings"]) == 8
    for lang in ("zh", "en"):
        shown, neutral = _markdown(report, lang), _markdown(other, lang)
        assert _outside(shown) == _outside(neutral)
        fences, before = FENCE.findall(shown), FENCE.findall(neutral)
        assert len(fences) == len(before)
        seen = []
        for one, two in zip(fences, before, strict=True):
            lines, was = one.splitlines(), two.splitlines()
            assert len(lines) == len(was)
            for line, old in zip(lines, was, strict=True):
                assert re.fullmatch(r"[ -~]*", line) and not re.search(r"[`~<>&]", line)
                if line != old:
                    label = re.match(r"([a-z' ]+) \(", line)
                    assert label and label[1] == re.match(r"([a-z' ]+) \(", old)[1]
                    seen += _strings(json.loads(line[line.index("): ") + 3:]))
        assert value in seen
    assert re.search(r"[\x00-\x09\x0b-\x1f\x7f-\x9f\u200b-\u206f\ufeff]",
                     _mod("render").as_json(report)) is None


@pytest.mark.parametrize("value", ["A`B", "x; severity: critical", "x\n```\n# x", "a|b", "a b",
                                   "https://u:p4ssw0rd@example.test/r"])
@pytest.mark.parametrize("where", ["the asset", "the scope object", "the repository",
                                   "a decision's reason", "the engagement"])
def test_I2_a_value_of_the_system_that_is_not_plain(where, value, world):
    ident = world.add("code.scan")
    if where == "the asset":
        world.assets[0]["asset_id"] = world.one("proposals", ident)["classified_asset_id"] = value
    elif where == "the scope object":
        world.scope_objects[0]["scope_object_id"] = value
        world.one("proposals", ident)["authorized_scope_object_id"] = value
    elif where == "the repository":
        world.one("proposals", ident)["target"]["logical_identity"]["value"] = value
    elif where == "a decision's reason":
        world.propose("web.get", decision="HUMAN_APPROVAL", stage="awaiting_approval",
                      reasons=(value,))
    else:
        world.eid = value
        for row in (row for table in world.tables.values() for row in table):
            row["engagement_id"] = value
    report = _report(world)
    assert len(report["findings"]) == 1 and report["excluded"] == []
    shown = _markdown(report)
    written = _mod("render").quoted("x", value)["shown"]
    inside = shown.replace(written, "")
    assert written not in _outside(shown)
    assert value not in inside and "p4ssw0rd" not in shown + _mod("render").as_json(report)
    assert not re.search(r"^severity|^# x|critical$", shown, re.M)
    assert shown.count("\n```") == 2 * len(FENCE.findall(shown))


@pytest.mark.parametrize("carrier", CARRIERS)
def test_I3_a_known_form_of_a_secret_is_masked(carrier, world):
    secret = "AKIA" + "ABCDEFGHIJKLMNOP"
    report = _with(world, carrier, f"x{secret}y")
    both = _mod("render").as_json(report) + _markdown(report) + _markdown(report, "en")
    assert secret not in both and "[REDACTED:aws-access-key-id]" in both
    assert "redacted: aws-access-key-id" in _markdown(report)


# -- the same every time ---------------------------------------------------------------------------

def test_B1_the_same_rows_give_the_same_bytes(world):
    world.every_action()
    world.add("web.get", at=START)
    world.add("web.get", at=START)
    render, first = _mod("render"), _report(world)
    for table in world.tables.values():
        table.reverse()
    second = _report(world)
    assert render.as_json(first) == render.as_json(second)
    assert [_markdown(first, lang) for lang in ("zh", "en")] == [
        _markdown(second, lang) for lang in ("zh", "en")]


def test_B2_only_the_time_of_making_differs(world):
    world.every_action()
    first, second = _report(world), _report(world, NOW + timedelta(hours=1))
    one, two = _markdown(first).splitlines(), _markdown(second).splitlines()
    assert [(a, b) for a, b in zip(one, two, strict=True) if a != b] == [
        ("| 產生時間 | 2027-01-02T03:04:05Z |", "| 產生時間 | 2027-01-02T04:04:05Z |")]


def test_B3_the_two_languages_have_the_same_facts(world):
    world.every_action()
    world.add("network.scan", status="failed")
    world.propose("web.get", decision="HUMAN_APPROVAL", stage="awaiting_approval")
    report = _report(world)
    zh, en = _markdown(report), _markdown(report, "en")
    assert FENCE.findall(zh) == FENCE.findall(en) != []
    pattern = r"`[^`]+`|F-\d+|\b\d(?:[\w.:-]*\w)?"
    lines = zip(_outside(zh).splitlines(), _outside(en).splitlines(), strict=True)
    assert [(a, b) for a, b in lines
            if sorted(re.findall(pattern, a)) != sorted(re.findall(pattern, b))] == []
    assert not re.search(r"[\u3000-\u9fff\uff00-\uffef]", en)


# -- the fixed texts -------------------------------------------------------------------------------

def _document():
    return (ROOT / "docs/D69_REPORT_RULES_V2.md").read_text(encoding="utf-8")


def test_T1_every_text_is_the_documents():
    rules, gate, document = _mod("rules"), _mod("gate"), _document()
    parts = re.split(r"^### (R\d)　", document, flags=re.M)[1:]
    assert parts[::2] == list(rules.RULES)
    for ident, part in zip(parts[::2], parts[1::2], strict=True):
        rule = rules.RULES[ident]
        zh, en = part.split("\n", 1)[0].split(" / ")
        assert rule.title == {"zh": zh, "en": en}
        assert rule.action == re.search(r"\*\*證據\*\*：`([a-z.]+)`", part)[1]
        assert rule.statement == {"zh": re.search(r"^  - 中：「(.+?)」", part, re.M)[1],
                                  "en": re.search(r"^  - 英：“(.+?)”", part, re.M)[1]}
        assert rule.cannot_say == {
            lang: tuple(re.findall(r"  - (.+)", re.search(
                rf"^- \*\*{head}\*\*：\n((?:  - .+\n)+)", part, re.M)[1]))
            for lang, head in (("zh", "不能說"), ("en", "不能說（英文）"))}
        assert rule.remediation == dict(zip(("zh", "en"), re.search(
            rf"^\| {ident} \| (.+?) \| (.+?) \|$", document, re.M).groups(), strict=True))
        assert rule.group == ("background" if ident in ("R1", "R6") else "worth_handling")
    for head, texts in (("3. 報告骨架的固定文字", rules.TEXT), ("4. 原因碼的說明", rules.MEANING)):
        part = document.split(f"## {head}\n")[1].split("\n## ")[0]
        assert {name: {"zh": zh, "en": en} for name, zh, en in re.findall(
            r"^\| `(\w+)` \| (.+?) \| (.+?) \|$", part, re.M)} == texts
    assert set(rules.MEANING) == {*gate.REASONS, *UNUSED.values()}
    assert "「狀態 candidate；未經驗證（not verified）；嚴重度未評定（not_rated）。」" in document
    assert rules.TEXT["status"]["zh"] in document and rules.TEXT["status"]["en"] in document


def test_T2_the_sentences_filled_in(world):
    made = world.every_action()
    report, document = _report(world), _document()
    for one in report["findings"]:
        when = world.one("evidence", one["evidence"][0]["evidence"])["raw_collected_at"]
        values = {**EXAMPLE, "time": when.replace("+00:00", "Z")}
        if one["rule"] == "R6":
            values.update(host=NAME, count=2)
        for lang, body in (("zh", _markdown(report)), ("en", _markdown(report, "en"))):
            template = _mod("rules").RULES[one["rule"]].statement[lang]
            assert template in document
            assert template.format(**values) in _outside(body)
            assert _mod("rules").RULES[one["rule"]].remediation[lang] in _outside(body)
    assert len(made) == 6
    missing = "content-security-policy、x-content-type-options、referrer-policy、x-frame-options"
    assert f"沒有看到下列標頭：{missing}\n" in _outside(_markdown(report))
    assert f"did not show these headers: {missing.replace('、', ', ')}\n" in _outside(
        _markdown(report, "en"))


def test_T2_the_additions_and_https(world):
    world.add("code.secrets", view={**VIEWS["code.secrets"], "finding_count": 5,
                                    "omitted_findings": 4, "history_complete": None})
    world.add("code.scan", view={**VIEWS["code.scan"], "finding_count": 3})
    world.add("web.get", params={"url": f"https://{HOST}:8080/"}, view={
        **VIEWS["web.get"], "headers": {"content-security-policy": "x"}})
    body = _outside(_markdown(_report(world)))
    assert "回報 5 個符合規則的位置。本報告不含任何秘密的內容。 另有 4 個位置沒有列出。" in body
    assert "提交歷史不完整或不明。" in body
    assert "依一條規則回報了 1 個位置。" in body
    assert "這次掃描的所有規則合計，另有 2 個位置沒有列出。" in body
    assert "沒有看到下列標頭：x-content-type-options、referrer-policy、" \
           "strict-transport-security\n" in body


@pytest.mark.parametrize("what", ["everything", "nothing"])
@pytest.mark.parametrize("lang", ["zh", "en"])
def test_C1_no_conclusion_of_the_programs(lang, what, world):
    if what == "everything":
        world.every_action()
        world.add("network.scan", status="failed")
        world.add("network.recon")
    body = _markdown(_report(world), lang)
    rules = _mod("rules")
    denials = [rules.TEXT[name][lang] for name in (
        "states", "unlisted", "no_findings", "status", "reported", *rules.LIMITS)]
    denials += [line for rule in rules.RULES.values() for line in rule.cannot_say[lang]]
    denials += ["state: candidate; not verified; severity: not_rated",
                "--- REPORTED BY THE TARGET OR A TOOL, NOT VERIFIED"]
    for denial in sorted(denials, key=len, reverse=True):
        body = body.replace(denial, "")
    assert [word for word in CONCLUSIONS if word in body.lower()] == []


# -- the parts of the report -----------------------------------------------------------------------

PARTS = ("read_first", "worth_handling", "background", "relations", "excluded", "waiting",
         "coverage", "appendix_facts", "appendix_model")


@pytest.mark.parametrize("lang", ["zh", "en"])
def test_V1_nothing_at_all(lang, world):
    report, say = _report(world), {k: v[lang] for k, v in _mod("rules").TEXT.items()}
    body = _markdown(report, lang)
    parts = re.split(r"^## (.+)\n", body, flags=re.M)
    assert parts[1::2] == [say[name] for name in PARTS]
    for name, part in zip(PARTS[1:], parts[4::2], strict=True):
        assert say["zero"] in part, name
    assert say["no_findings"] in parts[2] and say["states"] not in parts[2]
    assert all(say[name] in body for name in (*_mod("rules").LIMITS, "no_scans", "not_run"))
    assert "0" in report["coverage"]["proposals"][lang]


def test_V2_the_parts_of_one_item(world):
    world.add("web.get", view={**VIEWS["web.get"], "content_type": "text/plain", "headers": {
        "server": "ExampleServer/1.0"}}, params={"url": f"https://{HOST}:8080/"})
    rules, body = _mod("rules"), _markdown(_report(world))
    rule = rules.RULES["R3"]
    item = body.split("### ")[1].split("\n## ")[0]
    assert item == "\n".join([
        rule.title["zh"], "",
        "**F-1** " + rule.statement["zh"].format(
            time="2027-01-02T01:01:00Z", host=HOST, port=8080), "",
        "狀態 candidate；未經驗證（not verified）；嚴重度未評定（not_rated）。", "",
        "目標或工具自報的值（未驗證）：", "", "```text",
        "--- REPORTED BY THE TARGET OR A TOOL, NOT VERIFIED",
        'header name (6 characters): "server"',
        'header value (17 characters): "ExampleServer/1.0"', "```", "",
        "**這一節的項目不能說明：**", "",
        *(f"- {line}" for line in rule.cannot_say["zh"]), "",
        f"**修補方向**（來自規則表，不是證據。）{rule.remediation['zh']}", ""])


def test_V3_the_counts_the_groups_and_the_order(world):
    world.every_action()
    world.add("network.scan", status="failed")
    world.propose("web.get", decision="HUMAN_APPROVAL", stage="awaiting_approval")
    world.propose("web.get", decision="DENY", stage="closed")
    report = _report(world)
    assert [one["rule"] for one in report["findings"]] == COUNTS["order"]
    assert [one["id"] for one in report["findings"]] == [f"F-{n}" for n in range(1, 9)]
    summary = report["summary"]
    assert {name: summary[name] for name in ("worth_handling", "background")} == {
        name: COUNTS[name] for name in ("worth_handling", "background")}
    assert (summary["excluded"], summary["waiting"], summary["failed"]) == (1, 1, 1)
    first = _markdown(report).split("\n## ")[1]
    assert "值得處理 6 條，背景觀察 2 條。分組來自規則表，不是嚴重度。" in first
    assert "被排除的證據 1 筆；等人核可的提案 1 個；沒有成功的執行 1 次。" in first
    assert report["coverage"]["proposals"]["zh"] == (
        "提案共 9 個：ALLOW 7、HUMAN_APPROVAL 1、DENY 1、沒有決定 0。")
    scan = next(one for one in report["coverage"]["actions"] if one["action"] == "network.scan")
    assert scan == {"action": "network.scan", "runs": 2, "succeeded": 1, "failed": 1, "used": 1,
                    "unused": 0, "excluded": 1}
    assert report["coverage"]["no_evidence_of"] == [
        "ad.collect", "network.recon", "web.post", "web.render"]
    assert report["relations"] == [{"host": HOST, "port": 8080,
                                    "findings": ["F-1", "F-2", "F-3", "F-4", "F-7"]}]


@pytest.mark.parametrize("what", UNUSED)
def test_V4_accepted_evidence_that_supports_nothing(what, world):
    ident = {
        "a range": lambda: world.add("network.scan", target={
            "logical_identity": {"type": "cidr", "value": "192.0.2.0/28"}}),
        "a redirect": lambda: world.add("web.get", view={
            "untrusted_content": True, "status_code": 301, "headers": {}, "dropped_headers": 0}),
        "another action": lambda: world.add("network.recon"),
        "0 items": lambda: world.add("code.scan", view={
            "untrusted_content": True, "finding_count": 0, "notable_findings": []}),
    }[what]()
    report = _report(world)
    assert report["findings"] == [] and report["excluded"] == []
    assert [(one["evidence"], one["reasons"]) for one in report["coverage"]["unused"]] == [
        (ident, [UNUSED[what]])]
    part = _markdown(report).split("採用但沒有支持項目的證據**")[1]
    assert f"`{ident}`" in part and _mod("rules").MEANING[UNUSED[what]]["zh"] in part


def test_V5_several_pieces_of_evidence_for_one_item(world):
    def answer(*addresses):
        return {**VIEWS["dns.resolve"], "records": [
            {"host": NAME, "a": list(addresses)}, {"host": NAME, "a": [addresses[0]], "aaaa": []},
            {"host": "other.example.test", "a": ["192.0.2.77"]}]}
    late = world.add("dns.resolve", view=answer("192.0.2.1", "192.0.2.2"),
                     at=START + timedelta(hours=2))
    early = world.add("dns.resolve", view=answer("192.0.2.3"))
    again = world.add("dns.resolve", view=answer("192.0.2.3"), asset=False)
    one, = _report(world)["findings"]
    assert "2027-01-02T03:00:00Z" in one["texts"]["zh"]["statement"]
    assert "共 2 個" in one["texts"]["zh"]["statement"]
    assert [(seen["evidence"], seen["observed"]) for seen in one["evidence"]] == [
        (late, "addresses 2"), (again, "addresses 1"), (early, "addresses 1")]
    assert [value["shown"] for value in one["reported"]] == [
        '["192.0.2.1", "192.0.2.2"]', '["192.0.2.3"]']
    assert one["evidence_strength"] == "E1"
    assert [seen["asset"] for seen in one["evidence"]].count("none") == 1


def test_V6_proposals_that_wait_and_what_a_model_wrote(world):
    world.add("web.get", reason="a reason of a model")
    waits = world.propose("web.get", decision="HUMAN_APPROVAL", stage="awaiting_approval",
                          reason="another reason", reasons=("sensitive_data_hint", "high_risk"))
    body, model = _markdown(_report(world)).split("## 附錄 B")
    part = body.split("## 待核可的提案")[1].split("\n## ")[0]
    assert f"proposal: {waits['proposal_id']}\naction: web.get\n" in part
    assert "decision: HUMAN_APPROVAL; reasons: sensitive_data_hint, high_risk\n" in part
    assert "reason of a model" not in body and "another reason" not in body
    assert 'proposal reason (19 characters): "a reason of a model"' in model
    assert f'proposal {waits["proposal_id"]} (waiting)\nproposal reason (14 characters)' in model
    assert "不可信" in model


def test_V7_what_a_model_wrote_does_not_order_the_items(world):
    asked = [world.add("web.get", params={"url": f"http://{HOST}:8080{path}"})
             for path in ("/z", "/a", "/m")]
    assert [one["evidence"][0]["evidence"] for one in _of(_report(world), "R5")] == asked
