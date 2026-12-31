# ruff: noqa: E501  -- the edits quote source lines verbatim; they must match exactly
"""The mutations of the findings report (D69-REPORT, plan items 319 to 322), as runnable checks
(``mutation_check.py``).

``python scripts/mutations_findings_report.py --list`` names them. The tables they are held against
are the pre-registered blocks of ``tests/test_findings_report.py``,
``tests/test_findings_report_structure.py`` and ``tests/test_findings_report_v2.py``.
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from mutation_check import Edit, Mutation, main  # noqa: E402

TABLE, SHAPE = "tests/test_findings_report.py", "tests/test_findings_report_structure.py"
FORM2 = "tests/test_findings_report_v2.py"
W1, W2 = "test_W1_the_items_of_one_rule_are_one_section", "test_W2_one_section_for_each_rule"
W3, W4 = "test_W3_the_form_of_the_json", "test_W4_the_appendices_did_not_change"
W5, W6 = "test_W5_the_actions_are_those_of_the_registry", "test_W6_the_actions_without_evidence"
W7, W8 = "test_W7_the_two_sentences_and_the_version", "test_W8_the_body_names_no_rule_by_its_number"
W9 = "test_W9_the_tools_own_number_only_when_it_gives_one"
GATE, RULE = "control_plane/reporting/gate.py", "control_plane/reporting/rules.py"
RENDER, SCRIPT = "control_plane/reporting/render.py", "scripts/write_findings_report.py"
G1, G2 = "test_G1_each_condition_of_the_gate", "test_G2_the_source_of_a_fingerprint"
G3, G5 = "test_G3_the_database_gives_the_same_report", "test_G5_allowed_and_approved_count"
R = "test_R1_to_R8_each_condition"
S1, S2 = "test_S1_a_shadow_is_refused_before_the_database", "test_S2_the_customer_of_the_shadows"
D2, O1 = "test_D2_a_write_is_refused_by_the_database", "test_O1_where_it_may_not_be_written"
O2, O3 = "test_O2_a_failure_leaves_nothing", "test_O3_the_two_files"
I1, I2 = "test_I1_nothing_gets_out_of_its_quotation", "test_I2_a_value_of_the_system_that_is_not_plain"
I3, B1 = "test_I3_a_known_form_of_a_secret_is_masked", "test_B1_the_same_rows_give_the_same_bytes"
B3, T1 = "test_B3_the_two_languages_have_the_same_facts", "test_T1_every_text_is_the_documents"
T2, C1 = "test_T2_the_sentences_filled_in", "test_C1_no_conclusion_of_the_programs"
V1, V2 = "test_V1_nothing_at_all", "test_V2_the_parts_of_one_item"
V3, V4 = "test_V3_the_counts_the_groups_and_the_order", "test_V4_accepted_evidence_that_supports_nothing"
V5, V6 = "test_V5_several_pieces_of_evidence_for_one_item", "test_V6_proposals_that_wait_and_what_a_model_wrote"
V7 = "test_V7_what_a_model_wrote_does_not_order_the_items"


def one(ident, summary, path, old, new, *targets, test=TABLE):
    """``targets``: a cell, or ``cell[parameter]``. The cells named are run whole."""
    names = dict.fromkeys(target.partition("[")[0] for target in targets)
    return Mutation(f"RPT-{ident}", summary, tuple(f"{test}::{name}" for name in names),
                    edits=(Edit(path, old, new),), targets=targets)


def gate(ident, summary, old, new, *ways, cell=G1):
    return one(ident, summary, GATE, old, new, *(f"{cell}[{way}]" for way in ways))


def rule(ident, summary, old, new, *ways):
    return one(ident, summary, RULE, old, new, *(f"{R}[{way}]" for way in ways))


CATALOGUE = [
    # the seven conditions
    gate("1", "a row that is not found is no reason", "            if row is None:\n                why.append(code)\n", "            if row is None:\n                pass\n", "no run", "no proposal", "no capability"),
    gate("2", "the engagements are not compared", "row is not None and row[\"engagement_id\"] != rows.engagement_id", "False", "run of another engagement", "evidence of another engagement"),
    gate("3", "a run that did not succeed counts", "if run and run[\"status\"] != \"succeeded\":", "if False:", "run failed", "outcome unknown"),
    gate("4", "only a failed run is left out", "if run and run[\"status\"] != \"succeeded\":", "if run and run[\"status\"] == \"failed\":", "outcome unknown"),
    gate("5", "the capability may be of another proposal", "if run and capability and capability[\"proposal_id\"] != run[\"proposal_id\"]:", "if False:", "capability of another proposal"),
    gate("6", "a DENY counts", "elif proposal[\"decision\"] != \"ALLOW\":", "elif proposal[\"decision\"] is None:", "DENY"),
    gate("7", "no decision counts", "elif proposal[\"decision\"] != \"ALLOW\":", "elif proposal[\"decision\"] == \"DENY\":", "undecided"),
    gate("8", "an approval is not asked for", "            if proposal[\"decision\"] == \"HUMAN_APPROVAL\":\n                approval", "            if proposal[\"decision\"] == \"HUMAN_APPROVAL\":\n                pass\n            elif False:\n                approval", "a person was asked, no approval", "a person was asked, another's approval"),
    gate("9", "the approval of another proposal is enough", "if (approval is None or approval[\"proposal_id\"] != proposal[\"proposal_id\"]\n                        or", "if (approval is None or", "a person was asked, another's approval"),
    gate("10", "the scope object need not be there", "if scope is None or scope[\"engagement_id\"] != rows.engagement_id:", "if False:", "no scope object", "scope object not registered"),
    gate("11", "provenance need not be complete", "if proposal[\"provenance_complete\"] is not True:", "if False:", "provenance not complete"),
    gate("12", "the run need not have made the evidence", "if (evidence[\"run_id\"], evidence[\"evidence_id\"]) not in edges:", "if False:", "no edge", "edge of another engagement"),
    gate("13", "a raw file that is gone is no reason", "        why.append(\"raw_file_not_found\")\n", "        pass\n", "raw file gone"),
    gate("14", "the raw file is not hashed again", "elif actual != evidence[\"raw_sha256\"]:", "elif False:", "raw file changed"),
    gate("15", "the audit record need not be there", "    if len(recorded) != 1:\n        why.append(\"audit_record_not_found\")\n    elif", "    if len(recorded) != 1:\n        pass\n    elif", "no audit record", "two audit records"),
    gate("16", "the audit record's sha256 is not compared", "elif recorded[0] != evidence[\"raw_sha256\"]:", "elif False:", "audit record differs"),
    gate("17", "any mark is a mark", "view.get(\"untrusted_content\") is not True", "not view.get(\"untrusted_content\")", "marked with a word"),
    gate("18", "the mark is not asked for", "view.get(\"untrusted_content\") is not True", "False", "not marked"),
    gate("19", "a view that failed counts", "(\"view_failed\", \"output_truncated\", \"egress_proxy_answer\")", "(\"output_truncated\", \"egress_proxy_answer\")", "view failed"),
    gate("20", "a cut output counts", "(\"view_failed\", \"output_truncated\", \"egress_proxy_answer\")", "(\"view_failed\", \"egress_proxy_answer\")", "output truncated"),
    gate("21", "the proxy's answer counts", "(\"view_failed\", \"output_truncated\", \"egress_proxy_answer\")", "(\"view_failed\", \"output_truncated\")", "the proxy answered"),
    one("22", "a fingerprint's source is not looked at", GATE, "        if item.action == FINGERPRINT:\n", "        if False:\n", G2),
    gate("23", "an excluded source is no reason", "        if source.reasons:\n", "        if False:\n", "itself excluded", cell=G2),
    gate("24", "the source's sha256 is not compared", "if context.get(\"source_raw_sha256\") != source.evidence[\"raw_sha256\"]:", "if False:", "another sha256", cell=G2),
    gate("25", "anything is a source", "elif source.action != WEB_GET:", "elif False:", "a scan", cell=G2),
    one("26", "what an approval allowed does not count", GATE, "            if proposal[\"decision\"] == \"HUMAN_APPROVAL\":\n", "            if False:\n", G5),
    # the shadows, the database
    one("27", "a shadow is refused after the database is opened", GATE, "    if engagement_id.strip().upper().startswith(SHADOW_PREFIX):\n        raise ReportRefused(SHADOW_REFUSED)\n    with engagement_scope(engagement_id) as conn:\n", "    with engagement_scope(engagement_id) as conn:\n        if engagement_id.strip().upper().startswith(SHADOW_PREFIX):\n            raise ReportRefused(SHADOW_REFUSED)\n", S1),
    one("28", "a shadow's name in small letters is not one", GATE, "engagement_id.strip().upper()", "engagement_id.strip()", f"{S1}[eng-shadow-lab-1]"),
    one("29", "the shadows' customer is not refused", GATE, "        if customer == SHADOW_CUSTOMER:\n            raise ReportRefused(SHADOW_REFUSED)\n        found = conn", "        found = conn", S2),
    one("30", "the transaction may write", GATE, "        conn.execute(text(\"SET TRANSACTION READ ONLY\"))\n", "", D2),
    one("31", "the approvals are not read", GATE, "SELECT approval_id, engagement_id, proposal_id FROM approvals)", "SELECT approval_id, engagement_id, proposal_id FROM approvals LIMIT 0)", G3),
    # the rules
    rule("32", "R1 takes a range", "if found is None or found[0] not in (\"ip\", \"fqdn\") or not _HOST.fullmatch(found[1]):", "if found is None or found[0] not in (\"ip\", \"fqdn\", \"cidr\"):", "R1-a range"),
    rule("33", "R1 takes udp", "if port is None or entry.get(\"protocol\") != \"tcp\":", "if port is None or entry.get(\"protocol\") not in (\"tcp\", \"udp\"):", "R1-udp"),
    rule("34", "R1 takes any protocol", "if port is None or entry.get(\"protocol\") != \"tcp\":", "if port is None:", "R1-udp", "R1-sctp"),
    rule("35", "R1 takes a ping", "SCAN_TYPES = (\"connect\", \"version\")", "SCAN_TYPES = (\"connect\", \"version\", \"ping\")", "R1-ping"),
    rule("36", "R1 takes a port that is not open", "or entry.get(\"state\") != \"open\":", ":", "R1-closed"),
    rule("37", "R1 takes several hosts", "            or len(_strings(view.get(\"hosts\")) or ()) != 1\n", "", "R1-two hosts", "R1-no host"),
    rule("38", "a yes is a number", "if type(value) is not int or value < low", "if not isinstance(value, int) or value < low", "R1-port as true", "R5-dropped as false", "R6-dropped as false", "R7-count as true", "R8-count as true"),
    rule("39", "R2 takes https", "or found[0].scheme != \"http\" or", "or", "R2-https"),
    rule("40", "R2 takes a redirect", " or 300 <= status <= 399:", ":", "R2-status 300", "R2-status 399"),
    rule("41", "R2 leaves 400 out", "300 <= status <= 399:", "300 <= status <= 400:", "R2-status 400"),
    rule("42", "the URL's host is not compared", " or (parts.hostname or \"\") != name.lower():", ":", "R2-another host"),
    rule("43", "R3 reads the server header only", "for name in (\"server\", \"x-powered-by\"):", "for name in (\"server\",):", "R3-x-powered-by", "R3-both"),
    rule("44", "R4 takes output that was not parsed", " or item.view.get(\"parsed\") is not True", "", "R4-not parsed", "R4-parsed as text"),
    rule("45", "R4 takes a component without a version", "if not plugin[\"name\"] or not versions:", "if not plugin[\"name\"] or versions is None:", "R4-no version", "R4-empty versions"),
    rule("46", "R5 does not ask how many were dropped", "\n            or _int(view.get(\"dropped_headers\"), 0, 0) is None):", "):", "R5-one dropped", "R5-dropped as false"),
    rule("47", "R5 takes any type", " or not kind.lower().startswith(\"text/html\")", "", "R5-plain text"),
    rule("48", "R5 asks for x-frame-options beside a policy", "if FRAME not in headers and POLICY not in headers:", "if FRAME not in headers:", "R5-none missing"),
    rule("49", "R6 takes another name's answer", "        if record[\"host\"].lower().rstrip(\".\") != asked:\n            continue\n", "", "R6-another name"),
    rule("50", "R6 does not ask what was dropped", "            or _int(view.get(\"dropped_values\"), 0, 0) is None\n", "", "R6-one dropped", "R6-dropped as false"),
    rule("51", "R7 takes a scan that is not complete", " or view.get(\"scan_complete\") is not True", "", "R7-not complete", "R7-complete as text"),
    one("52", "an address is counted twice", RULE, "values if value not in addresses]", "values]", V5),
    one("53", "the oldest evidence is the item's", RULE, "one.item.evidence_id), reverse=True)))", "one.item.evidence_id))))", V5),
    one("54", "the path orders the items", RULE, "*where, item.collected_at,\n            item.evidence_id, one.latest.key)", "*where, one.latest.key)", V7),
    one("55", "R1 is worth handling", RULE, "\"R1\", BACKGROUND, \"network.scan\"", "\"R1\", WORTH, \"network.scan\"", T1, V3),
    one("56", "a sentence is another one", RULE, "on {host} accepted a connection ", "on {host} accepts a connection ", T1),
    one("57", "a scan of a range is not named as one", RULE, "        return NOT_ATTRIBUTABLE\n", "        return NOT_HELD\n", f"{V4}[a range]"),
    # what others wrote
    one("58", "a value is put in as it is", RENDER, "    return re.sub(r\"[`~<>&\\x7f]\", lambda found: f\"\\\\u{ord(found[0]):04x}\",\n                  json.dumps(value, ensure_ascii=True))\n", "    return f'\"{value}\"' if isinstance(value, str) else json.dumps(value)\n", I1),
    one("59", "a value is JSON and not only ASCII", RENDER, "json.dumps(value, ensure_ascii=True))", "json.dumps(value, ensure_ascii=False))", f"{I1}[bidi-header value]", f"{I1}[bidi-version]"),
    one("60", "a backtick stays", RENDER, "[`~<>&\\x7f]", "[~<>&\\x7f]", f"{I1}[the end of a fence-header value]"),
    one("61", "HTML stays", RENDER, "[`~<>&\\x7f]", "[`~\\x7f]", f"{I1}[html-component name]"),
    one("62", "what others wrote is not masked", RENDER, "        done = redact_snippet(value)\n        found.update(done.patterns_matched)\n        return done.text\n", "        return value\n", I3),
    one("63", "a fact is put in as it is", RENDER, "    return shown if _PLAIN.fullmatch(shown) else _json(shown)\n", "    return shown\n", I2),
    one("64", "a fact is not masked", RENDER, "    shown = redact_snippet(str(value)).text\n", "    shown = str(value)\n", I2),
    one("65", "a fact goes into a table as it is", RENDER, "    return f\"`{value}`\" if _PLAIN.fullmatch(value) and len(value) <= 64 else otherwise\n", "    return f\"`{value}`\"\n", I2),
    one("66", "a model's text is in the body", RENDER, "                          f\"state: {one['state']}\")\n", "                          f\"state: {one['state']}\", *(_line(text) for said in report[\"model_text\"]\n                                                       for text in said[\"text\"]))\n", V6),
    # the parts of the report
    one("67", "the limits are left out", RENDER, "    return [*out, f\"**{say['cannot']}**\", \"\", *(f\"- {one[lang]}\" for one in report[\"limits\"]), \"\"]\n", "    return out\n", V1),
    one("68", "the coverage is left out", RENDER, "    out += _coverage(report, lang, say, listed)\n", "", V1),
    one("69", "nothing excluded is not said", RENDER, "        out += [say[\"excluded_text\"], \"\", *_table(listed, _listing(report[\"excluded\"], lang, say))]\n    else:\n        out += [say[\"zero\"], \"\"]\n", "        out += [say[\"excluded_text\"], \"\", *_table(listed, _listing(report[\"excluded\"], lang, say))]\n", V1),
    one("70", "nothing excluded and the part is not there", RENDER, "    out += [f\"## {say['excluded']}\", \"\"]\n", "    out += [f\"## {say['excluded']}\", \"\"] if report[\"excluded\"] else []\n", V1),
    one("71", "no findings is not said", RENDER, "*((\"states\",) if made else (\"no_findings\",))", "*((\"states\",) if made else ())", V1),
    one("72", "an item does not say what it cannot say", RENDER, "*(f\"- {line}\" for line in text[\"cannot_say\"])", "*()", V2),
    one("73", "an item does not say its status", RENDER, "                said[\"status\"], \"\", say[\"reported\"]", "                say[\"reported\"]", V2),
    one("74", "a repair does not say where it comes from", RENDER, "_from(text, lang),\n", "\n", V2),
    one("75", "evidence that supports nothing is not listed", RENDER, "for item, why in unused]", "for item, why in unused[:0]]", V4),
    one("76", "runs that failed are not counted", RENDER, "count[\"runs\"] - count[\"succeeded\"] for count", "0 for count", V3),
    one("77", "a finding is confirmed", RENDER, "\"state\": \"candidate\"", "\"state\": \"confirmed\"", R),
    one("78", "a conclusion of the program's", RULE, "\"zh\": \"0 筆。\"", "\"zh\": \"0 筆，沒有問題。\"", T1, f"{C1}[zh-nothing]"),
    one("79", "the order of the rows shows", RENDER, "for row in sorted(\n        rows.proposals, key=lambda row: (row[\"created_at\"], row[\"proposal_id\"]))}", "for row in rows.proposals}", B1),
    one("80", "a fenced block is in the reader's language", RENDER, "_block(FACTS, f\"proposal:", "_block(say[\"waiting\"], f\"proposal:", B3),
    # the files
    one("81", "a directory in the repository is one", SCRIPT, "    if parent.is_relative_to(ROOT):\n", "    if False:\n", f"{O1}[in the repository]", f"{O1}[in it through a link]"),
    one("82", "a link into the repository is followed later", SCRIPT, "    if parent.is_relative_to(ROOT):\n", "    if out.parent.absolute().is_relative_to(ROOT):\n", f"{O1}[in it through a link]"),
    Mutation("RPT-83", "what exists is asked neither first nor last", (f"{TABLE}::{O1}",),
             edits=(Edit(SCRIPT, "    if os.path.lexists(out):\n", "    if False:\n"),
                    Edit(SCRIPT, "        if os.path.lexists(where):\n", "        if False:\n")),
             targets=(f"{O1}[a directory that exists]",)),
    Mutation("RPT-84", "a link to nowhere is not there, first and last", (f"{TABLE}::{O1}",),
             edits=(Edit(SCRIPT, "    if os.path.lexists(out):\n", "    if os.path.exists(out):\n"),
                    Edit(SCRIPT, "        if os.path.lexists(where):\n", "        if os.path.exists(where):\n")),
             targets=(f"{O1}[a link to nowhere]",)),
    one("85", "a failure leaves what was written", SCRIPT, "        shutil.rmtree(partial, ignore_errors=True)\n", "", O2),
    one("86", "the files are written in their place", SCRIPT, "    partial = Path(tempfile.mkdtemp(prefix=f\".{where.name}.\", suffix=\".partial\", dir=where.parent))\n    try:\n", "    partial = where\n    partial.mkdir()\n    try:\n", O2),
    one("87", "a failure is a success", SCRIPT, "              file=sys.stderr)\n        return 1\n", "              file=sys.stderr)\n        return 0\n", O2),
    one("88", "English when nothing is said", SCRIPT, "default=\"zh\"", "default=\"en\"", O3),
    one("89", "it can start a tool", GATE, "import hashlib\n", "import hashlib\n\nimport tool_gateway.registry  # noqa: F401\n", "test_X1_only_these_modules", "test_X2_nothing_forbidden_comes_with_it", test=SHAPE),
    one("90", "it writes a finding", GATE, "        found = conn.execute(text(_SQL)).mappings().one()\n", "        conn.execute(text(\"INSERT INTO findings DEFAULT VALUES\")) if False else None\n        found = conn.execute(text(_SQL)).mappings().one()\n", "test_X3_no_write_and_no_program", test=SHAPE),
    # the second form of the text (plan item 321)
    one("91", "every item says what the rule says of all", RENDER, "                *_block(REPORTED, *(map(_line, one[\"reported\"]) if one[\"reported\"] else [\"none\"]))]\n", "                *_block(REPORTED, *(map(_line, one[\"reported\"]) if one[\"reported\"] else [\"none\"])),\n                *(f\"- {line}\" for line in said[\"cannot_say\"])]\n", W1, W2, test=FORM2),
    one("92", "a section for every item", RENDER, "        for rule in dict.fromkeys(one[\"rule\"] for one in of):\n            out += _section([one for one in of if one[\"rule\"] == rule], lang, say)\n", "        for one in of:\n            out += _section([one], lang, say)\n", W1, W2, test=FORM2),
    one("93", "only the first item of a rule is shown", RENDER, "    for one in items:\n        said", "    for one in items[:1]:\n        said", W1, W2, test=FORM2),
    one("94", "an item does not say its number", RENDER, "**{one['id']}** ", "", W1, W2, test=FORM2),
    one("95", "the first item's sentence is every item's", RENDER, "        said = one[\"texts\"][lang]\n", "        said = text\n", W1, test=FORM2),
    one("96", "only actions that have a rule are listed", RENDER, "sorted(set(rules.REGISTERED_ACTIONS)\n", "sorted({rule.action for rule in rules.RULES.values()}\n", f"{W6}[nothing-zh]", f"{W6}[recon excluded-en]", test=FORM2),
    one("97", "an action without a rule does not say so", RENDER, "{'' if rules.has_rule(one) else note}", "", W6, test=FORM2),
    one("98", "excluded evidence counts as a result", RENDER, "                                     - {item.action for item in accepted}),", "                                     - {item.action for item in items}),", f"{W6}[recon excluded-zh]", test=FORM2),
    one("99", "an action is missing from the list", RULE, "\"web.get\", \"web.post\", \"web.render\",\n", "\"web.get\", \"web.render\",\n", W5, W6, test=FORM2),
    one("100", "the version of the rule table is the first", RULE, "\"findings-rules v2\"", "\"findings-rules v2 \"", W7, test=FORM2),
    one("101", "the tool's own number is not shown", RULE, "if certainty is not None else ()", "if False else ()", f"{W9}[True]", test=FORM2),
    one("102", "a number the tool did not give is shown", RULE, "if certainty is not None else ()", "if True else ()", f"{W9}[False]", test=FORM2),
    one("103", "the appendix lost a line", RENDER, "             f\"group: {one['group']}\",\n", "", W4, test=FORM2),
    one("104", "the JSON has a key more", RENDER, "        \"group\": rule.group, \"state\"", "        \"note\": None, \"group\": rule.group, \"state\"", W3, test=FORM2),
    one("105", "the body names a rule by its number", RULE, "所以不能拿來加強回應標頭那一類的發現。", "所以不能拿來加強 R3。", f"{W8}[zh]", W7, test=FORM2),
]


if __name__ == "__main__":
    main({entry.id: entry for entry in CATALOGUE})
