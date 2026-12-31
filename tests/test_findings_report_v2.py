"""D69-REPORT, the second form of the report's text (plan item 321).

The items of one rule are one section of the body; the actions without accepted evidence are all
those the platform has a tool for; two sentences of R4 are others. What did not change is held too:
the form of the JSON, the two appendices, the first table's document. Made-up data only
(``tests/report_support.py``).
"""

from __future__ import annotations

import copy
import hashlib
import json
import re
from pathlib import Path

import pytest

from tests.report_support import HOST, VIEWS, World
from tests.test_findings_report import NOW, _markdown, _mod, _report

ROOT = Path(__file__).resolve().parent.parent

# BEGIN PREREGISTERED
# Fixed before the change. Every cell asks for it first (_new) and fails before it is there with
# "not there before the change".
#
# | id | input                                            | expected                              |
# |----|--------------------------------------------------|---------------------------------------|
# | W1 | three items of one rule, zh and en               | one section: for each item its        |
# |    |                                                  | number, sentence, status and own      |
# |    |                                                  | quotation; the denials and the repair |
# |    |                                                  | once, after the last                  |
# | W2 | every rule, two items of R3 and R4               | one section for each rule, in the     |
# |    |                                                  | order of the items; every number once |
# | W3 | the JSON                                         | the keys of KEYS and no other;        |
# |    |                                                  | no_evidence_of is a list of names     |
# | W4 | the appendices of a fixed world                  | the first form's bytes (APPENDICES),  |
# |    |                                                  | but for the version of the rule table |
# | W5 | the list of actions                              | the keys of tool_gateway.registry's   |
# |    |                                                  | ADAPTERS, each once; every rule's     |
# |    |                                                  | action is one of them                 |
# | W6 | nothing; all with a rule; recon accepted; recon  | the names in LISTED, "no matching     |
# |    | excluded; zh and en                              | rule" at those of WITHOUT and at no   |
# |    |                                                  | other                                 |
# | W7 | the texts of R4; the version; the first document | SENTENCES; findings-rules v2; the old |
# |    |                                                  | sentences nowhere; FIRST unchanged    |
# | W8 | the body, zh and en                              | names no rule by its number           |
# | W9 | a component with and without the tool's number   | the line is there; is not there       |
WITHOUT = ("ad.collect", "network.recon", "web.post", "web.render")
RULED = ("code.scan", "code.secrets", "dns.resolve", "http.fingerprint", "network.scan", "web.get")
LISTED = {
    "nothing": sorted(WITHOUT + RULED),
    "all with a rule": list(WITHOUT),
    "recon accepted": ["ad.collect", "code.scan", "code.secrets", "dns.resolve",
                       "http.fingerprint", "network.scan", "web.get", "web.post", "web.render"],
    "recon excluded": sorted(WITHOUT + RULED),
}
SENTENCES = {
    "zh": ("這是獨立的第二個證據：它讀的是同一個回應，所以不能拿來加強回應標頭那一類的發現。",
           "工具給的信心數字是機率；那是工具自己的數字，有給才列出。"),
    "en": ("That this is a second, independent piece of evidence: it reads the same response, so "
           "it cannot support the findings about response headers.",
           "That the confidence number a tool gives is a probability; it is the tool's own number "
           "and is listed only when the tool gives one."),
}
FIRST = "2893cf640b9a5ce34f3c1bd097d08b46d8fc451cdbbf147f991ad9df0f19fbc0"
APPENDICES = "e7b0fe9af3f154dd4f6b3a89484bf11b5d4627656219b4451be3d5836fe031e5"
KEYS = {
    "": {"form", "engagement", "generated_at", "rules_version", "summary", "findings", "relations",
         "excluded", "waiting", "coverage", "limits", "model_text"},
    "findings": {"id", "rule", "rules_version", "group", "state", "verification", "severity",
                 "evidence_strength", "host", "port", "target", "texts", "reported", "evidence",
                 "proposals"},
    "texts": {"title", "statement", "more", "status", "cannot_say", "remediation",
              "remediation_from"},
    "coverage": {"actions", "unused", "scans", "no_evidence_of", "proposals"},
}
# END PREREGISTERED


def _new():
    rules = _mod("rules")
    assert rules.RULES_VERSION != "findings-rules v1", "not there before the change"
    return rules


@pytest.fixture
def world(tmp_path):
    _new()
    return World(tmp_path)


def _page(world, port, server):
    view = copy.deepcopy(VIEWS["web.get"])
    view["headers"] = {"server": server}
    view["content_type"] = "text/plain"
    return world.add("web.get", view=view, params={"url": f"https://{HOST}:{port}/"})


PAGES = ((8081, "One/1"), (8082, "Two/2"), (8083, "Three/3"))


def _body(markdown: str) -> str:
    return re.split(r"^## (?:附錄 A|Appendix A)", markdown, flags=re.M)[0]


@pytest.mark.parametrize("lang", ["zh", "en"])
def test_W1_the_items_of_one_rule_are_one_section(lang, world):
    rules = _mod("rules")
    for port, server in PAGES:
        _page(world, port, server)
    report, rule = _report(world), rules.RULES["R3"]
    text = {name: both[lang] for name, both in rules.TEXT.items()}
    sections = _body(_markdown(report, lang)).split("\n### ")[1:]
    assert len(sections) == 1
    want = [rule.title[lang], ""]
    for number, (port, server) in enumerate(PAGES, 1):
        said = rule.statement[lang].format(
            time=f"2027-01-02T01:0{number}:00Z", host=HOST, port=port)
        want += [f"**F-{number}** {said}", "", text["status"], "", text["reported"], "", "```text",
                 "--- REPORTED BY THE TARGET OR A TOOL, NOT VERIFIED",
                 'header name (6 characters): "server"',
                 f'header value ({len(server)} characters): "{server}"', "```", ""]
    source = {"zh": "（來自規則表，不是證據。）",
              "en": " (From the rule table, not from evidence.) "}[lang]
    want += [f"**{text['cannot_say']}**", "", *(f"- {line}" for line in rule.cannot_say[lang]), "",
             f"**{text['remediation']}**{source}{rule.remediation[lang]}", ""]
    assert sections[0].split("\n## ")[0] == "\n".join(want)


@pytest.mark.parametrize("lang", ["zh", "en"])
def test_W2_one_section_for_each_rule(lang, world):
    rules = _mod("rules")
    world.every_action()
    _page(world, 8081, "One/1")
    view = copy.deepcopy(VIEWS["http.fingerprint"])
    view["plugins"].append({"name": "AnotherWare", "version": ["1"]})
    world.add("http.fingerprint", view=view, source=world.add("web.get"))
    report = _report(world)
    body = _body(_markdown(report, lang))
    order = list(dict.fromkeys(one["rule"] for one in report["findings"]))
    assert order == ["R2", "R3", "R4", "R5", "R7", "R8", "R1", "R6"]
    assert re.findall(r"^### (.+)$", body, re.M) == [rules.RULES[one].title[lang] for one in order]
    assert re.findall(r"^\*\*(F-\d+)\*\* ", body, re.M) == [
        one["id"] for one in report["findings"]]
    assert [one["rule"] for one in report["findings"]].count("R3") == 2
    assert [one["rule"] for one in report["findings"]].count("R4") == 2
    for ident in order:
        for line in rules.RULES[ident].cannot_say[lang]:
            assert body.count(f"- {line}\n") == 1
        assert body.count(f"{rules.RULES[ident].remediation[lang]}\n") == 1
    assert body.count(rules.TEXT["status"][lang]) == len(report["findings"])


def test_W3_the_form_of_the_json(world):
    world.every_action()
    report = json.loads(_mod("render").as_json(_report(world)))
    assert set(report) == KEYS[""] and report["form"] == "cyberorch findings report, form 1"
    for one in report["findings"]:
        assert set(one) == KEYS["findings"] and set(one["texts"]) == {"zh", "en"}
        assert all(set(text) == KEYS["texts"] for text in one["texts"].values())
    assert set(report["coverage"]) == KEYS["coverage"]
    assert all(isinstance(one, str) for one in report["coverage"]["no_evidence_of"])


def fixed_appendices(directory) -> str:
    """The two appendices of a world whose names do not change from one run to the next."""
    world = World(directory, "ENG-TEST-FIXED")
    world.mark = "0f1x3d"
    world.scope, world.asset = "SCOPE-0f1x3d", "ASSET-0f1x3d"
    world.scope_objects[0]["scope_object_id"], world.assets[0]["asset_id"] = (
        world.scope, world.asset)
    world.every_action()
    world.propose("web.get", decision="HUMAN_APPROVAL", stage="awaiting_approval")
    report = _mod("render").build(world.rows(), NOW)
    return "".join(_markdown(report, lang)[len(_body(_markdown(report, lang))):]
                   for lang in ("zh", "en")).replace(
                       _mod("rules").RULES_VERSION, "findings-rules v1")


def test_W4_the_appendices_did_not_change(tmp_path):
    _new()
    text = fixed_appendices(tmp_path)
    assert text.count("finding: F-") == 16
    assert hashlib.sha256(text.encode()).hexdigest() == APPENDICES


def test_W5_the_actions_are_those_of_the_registry():
    rules = _new()
    from tool_gateway.registry import ADAPTERS
    assert list(rules.REGISTERED_ACTIONS) == sorted(ADAPTERS)
    assert {rule.action for rule in rules.RULES.values()} <= set(rules.REGISTERED_ACTIONS)


@pytest.mark.parametrize("lang", ["zh", "en"])
@pytest.mark.parametrize("what", LISTED)
def test_W6_the_actions_without_evidence(what, lang, world):
    if what == "all with a rule":
        world.every_action()
    elif what != "nothing":
        world.add("network.recon", status="succeeded" if what == "recon accepted" else "failed")
    report, text = _report(world), _mod("rules").TEXT
    assert report["coverage"]["no_evidence_of"] == LISTED[what]
    line, = [one for one in _markdown(report, lang).splitlines()
             if one.startswith(text["not_run"][lang])]
    mark = {"zh": "（沒有對應規則）", "en": " (no matching rule)"}[lang]
    assert line[len(text["not_run"][lang]):].lstrip() == ", ".join(
        f"`{one}`{mark if one in WITHOUT else ''}" for one in LISTED[what])


def test_W7_the_two_sentences_and_the_version(world):
    rules = _mod("rules")
    world.every_action()
    report = _report(world)
    assert rules.RULES_VERSION == report["rules_version"] == "findings-rules v2"
    for lang in ("zh", "en"):
        assert rules.RULES["R4"].cannot_say[lang][-2:] == SENTENCES[lang]
        shown = _markdown(report, lang)
        assert all(f"- {one}\n" in shown for one in SENTENCES[lang])
        assert "`certainty`" not in shown and "findings-rules v1" not in shown
    first = (ROOT / "docs/D69_REPORT_RULES.md").read_bytes()
    assert hashlib.sha256(first).hexdigest() == FIRST


@pytest.mark.parametrize("lang", ["zh", "en"])
def test_W8_the_body_names_no_rule_by_its_number(lang, world):
    world.every_action()
    assert re.findall(r"\bR[1-8]\b", _body(_markdown(_report(world), lang))) == []


@pytest.mark.parametrize("given", [True, False])
def test_W9_the_tools_own_number_only_when_it_gives_one(given, world):
    view = copy.deepcopy(VIEWS["http.fingerprint"])
    view["plugins"] = [{"name": "ExampleWare", "version": ["2.4"],
                        **({"certainty": 75} if given else {})}]
    world.add("http.fingerprint", view=view, source=world.add("web.get"))
    assert ("\ncertainty (1 value): 75\n" in _markdown(_report(world))) is given
    assert bool(re.search(r"^certainty\b", _markdown(_report(world)), re.M)) is given
