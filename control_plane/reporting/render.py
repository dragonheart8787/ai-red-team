"""The report as JSON, and the Markdown made from that JSON alone (D69-REPORT).

Three kinds of text are kept apart: what the system knows, what a target or a tool reported, and
what a model wrote. The last two go through :func:`quoted` and nothing else: the known secret forms
masked, then one JSON string on one line, printable ASCII, with no backtick, tilde, angle bracket or
ampersand left in it, always inside a fenced block and after a name of the system's. A value of the
system's that is not of one plain form is written the same way (:func:`fact`).

The Markdown is in one language; its fenced blocks, which hold every fact and every quotation, are
the same in both.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from typing import Any

from control_plane.evidence.redaction import redact_snippet
from control_plane.reporting import gate, rules
from control_plane.reporting.gate import Item, Rows

FORM = "cyberorch findings report, form 1"
STRENGTH = "E1"
LONGEST_FIELD = 4_000
FACTS = "--- facts of the system"
REPORTED = "--- REPORTED BY THE TARGET OR A TOOL, NOT VERIFIED"
MODEL = "--- WRITTEN BY A MODEL, NOT TO BE TRUSTED"
FENCE = "```"
_PLAIN = re.compile(r"[0-9A-Za-z._:/@#+=-]+")
_TIME = "%Y-%m-%dT%H:%M:%SZ"


# -- one value -------------------------------------------------------------------------------------

def _escaped(value: Any) -> str:
    """JSON in printable ASCII with none of the characters that end a fenced block or open HTML."""
    return re.sub(r"[`~<>&\x7f]", lambda found: f"\\u{ord(found[0]):04x}",
                  json.dumps(value, ensure_ascii=True))


def _json(value: Any) -> str:
    """One line of JSON. Only what is inside a string is escaped, so it is still JSON."""
    if isinstance(value, Mapping):
        inside = (f"{_escaped(key)}: {_json(value[key])}" for key in sorted(value))
        return "{" + ", ".join(inside) + "}"
    if isinstance(value, (list, tuple)):
        return "[" + ", ".join(map(_json, value)) + "]"
    return _escaped(value)


def _masked(value: Any, found: set[str]) -> Any:
    """``value`` with every string in it through ``redact_snippet``; anything that is not a string,
    a number, a yes or no, nothing, or a list or map of them is only named by its type."""
    if isinstance(value, str):
        done = redact_snippet(value)
        found.update(done.patterns_matched)
        return done.text
    if isinstance(value, Mapping):
        return {_masked(str(key), found): _masked(one, found) for key, one in value.items()}
    if isinstance(value, (list, tuple)):
        return [_masked(one, found) for one in value]
    return value if value is None or isinstance(value, (bool, int, float)) else type(value).__name__


def quoted(name: str, value: Any) -> dict[str, Any]:
    """What a target, a tool or a model wrote, as the report has it. ``name`` is the system's."""
    if value is None or value == "" or value == [] or value == {}:
        return {"name": name, "size": None, "redacted": [], "shown": "none"}
    size = (f"{len(value)} character{'' if len(value) == 1 else 's'}" if isinstance(value, str)
            else f"{len(value)} value{'' if len(value) == 1 else 's'}"
            if isinstance(value, (list, tuple, Mapping)) else "1 value")
    found: set[str] = set()
    whole = _json(_masked(value, found))
    if len(whole) > LONGEST_FIELD:
        sha = hashlib.sha256(whole.encode()).hexdigest()
        size += f", CUT: the first {LONGEST_FIELD} of {len(whole)}, sha256 of all {sha}"
        whole = _json(whole[:LONGEST_FIELD])
    return {"name": name, "size": size, "redacted": sorted(found), "shown": whole}


def fact(value: Any) -> str:
    """A value of the system's: as it is when it has one plain form, or else as JSON."""
    if value is None or value == "":
        return "none"
    shown = redact_snippet(str(value)).text
    return shown if _PLAIN.fullmatch(shown) else _json(shown)


def moment(value: datetime) -> str:
    return value.astimezone(UTC).strftime(_TIME)


# -- the JSON --------------------------------------------------------------------------------------

def _both(name: str, **values: Any) -> dict[str, str]:
    return {lang: rules.TEXT[name][lang].format(**values) for lang in rules.LANGUAGES}


def _asset(item: Item) -> str:
    ident = item.proposal["classified_asset_id"] if item.proposal else None
    if not ident:
        return "none"
    if item.asset is None:
        return f"{fact(ident)} (no registry row)"
    return (f"{fact(ident)} ({fact(item.asset['classification_authority'])}; "
            f"{fact(item.asset['classification_source'])})")


def _target(proposal: Mapping[str, Any]) -> str:
    target = proposal["target"] if isinstance(proposal["target"], Mapping) else {}
    found = target.get("logical_identity")
    found = found if isinstance(found, Mapping) else {}
    port = target.get("port")
    return (f"{fact(found.get('type'))} {fact(found.get('value'))}"
            + (f"; port {fact(port)}" if port is not None else ""))


def _evidence(item: Item) -> dict[str, str]:
    proposal, capability = item.proposal, item.capability
    decision = fact(proposal["decision"])
    if proposal["decision"] == "HUMAN_APPROVAL":
        decision += f", approval {fact(capability['approval_id'])}"
    return {
        "evidence": fact(item.evidence_id), "action": fact(item.action),
        "sha256": fact(item.evidence["raw_sha256"]), "collected at": moment(item.collected_at),
        "tool": f"{fact(item.evidence['tool'])} {fact(item.evidence['tool_version'])}",
        "ruleset": fact(item.evidence["ruleset_version"]),
        "run": fact(item.run["run_id"]), "proposal": fact(proposal["proposal_id"]),
        "decision": decision, "scope object": fact(proposal["authorized_scope_object_id"]),
        "asset": _asset(item),
    }


def _finding(number: int, found: rules.Finding) -> dict[str, Any]:
    rule, latest = found.rule, found.latest
    values = {**latest.values, "time": moment(latest.item.collected_at)}
    texts = {}
    for lang in rules.LANGUAGES:
        statement = rule.statement[lang].format(**values)
        if latest.names:
            statement += "、".join(latest.names) if lang == "zh" else " " + ", ".join(latest.names)
        texts[lang] = {
            "title": rule.title[lang], "statement": statement,
            "more": [rules.TEXT[name][lang].format(n=n) for name, n in latest.more],
            "status": rules.TEXT["status"][lang], "cannot_say": list(rule.cannot_say[lang]),
            "remediation": rule.remediation[lang],
            "remediation_from": rules.TEXT["from_table"][lang],
        }
    reported, held = [], set()
    for seen in found.seen:                      # the newest first; the same value once
        for name, value in seen.reported:
            one = quoted(name, value)
            if (name, one["shown"]) not in held:
                held.add((name, one["shown"]))
                reported.append({**one, "evidence": fact(seen.item.evidence_id)})
    evidence = []
    for seen in found.seen:
        evidence.append({**_evidence(seen.item), "observed": seen.observed})
        if seen.item.source is not None:
            evidence.append({**_evidence(seen.item.source), "observed": "read by the one above"})
    host, port = latest.values.get("host"), latest.values.get("port")
    return {
        "id": f"F-{number}", "rule": rule.ident, "rules_version": rules.RULES_VERSION,
        "group": rule.group, "state": "candidate", "verification": "not verified",
        "severity": "not_rated", "evidence_strength": STRENGTH,
        "host": fact(host) if host is not None else None, "port": port,
        "target": _target(latest.item.proposal), "texts": texts, "reported": reported,
        "evidence": evidence,
        "proposals": sorted({fact(seen.item.proposal["proposal_id"]) for seen in found.seen}),
    }


def _model_text(proposal: Mapping[str, Any], findings: Sequence[str]) -> dict[str, Any]:
    target = proposal["target"] if isinstance(proposal["target"], Mapping) else {}
    return {"proposal": fact(proposal["proposal_id"]), "findings": list(findings),
            "text": [quoted("proposal reason", proposal["reason"]),
                     quoted("path requested", target.get("path"))]}


def build(rows: Rows, generated_at: datetime) -> dict[str, Any]:
    """The whole report. The same rows, files and time give the same report."""
    items = gate.judge(rows)
    accepted, excluded, waiting = gate.accepted(items), gate.excluded(items), gate.waiting(rows)
    found, unused = rules.findings(accepted)
    made = [_finding(number, one) for number, one in enumerate(found, 1)]
    counts = gate.run_counts(rows)
    failed = sum(count["runs"] - count["succeeded"] for count in counts.values())
    groups = {group: sum(one["group"] == group for one in made) for group in rules.GROUPS}

    ports: dict[tuple[str, int], list[str]] = {}
    for one in made:
        if one["host"] is not None and one["port"] is not None:
            ports.setdefault((one["host"], one["port"]), []).append(one["id"])

    not_used = {item.evidence_id for item, _ in unused}
    actions = []
    for action in sorted(set(counts) | {item.action or "unknown" for item in items}):
        of = [item for item in items if (item.action or "unknown") == action]
        count = counts.get(action, {})
        ran, succeeded = count.get("runs", 0), count.get("succeeded", 0)
        actions.append({
            "action": fact(action), "runs": ran, "succeeded": succeeded,
            "failed": ran - succeeded,
            "used": sum(not item.reasons and item.evidence_id not in not_used for item in of),
            "unused": sum(item.evidence_id in not_used for item in of),
            "excluded": sum(bool(item.reasons) for item in of)})
    scans = [(f"{_target(item.proposal)}; ports {fact(item.params.get('ports'))}; "
              f"scan type {fact(item.params.get('scan_type'))}")
             for item in accepted if item.action == rules.RULES["R1"].action]
    decisions = [row["decision"] for row in rows.proposals]
    said = {row["proposal_id"]: row for row in sorted(
        rows.proposals, key=lambda row: (row["created_at"], row["proposal_id"]))}
    written = {ident: [one["id"] for one in made if fact(ident) in one["proposals"]]
               for ident in said}

    return {
        "form": FORM, "engagement": fact(rows.engagement_id),
        "generated_at": moment(generated_at), "rules_version": rules.RULES_VERSION,
        "summary": {
            **groups, "excluded": len(excluded), "waiting": len(waiting), "failed": failed,
            "texts": {name: _both(name, **groups, excluded=len(excluded), waiting=len(waiting),
                                  failed=failed)
                      for name in ("counts", *(("states",) if made else ("no_findings",)),
                                   "open_ends", "unlisted")}},
        "findings": made,
        "relations": [{"host": host, "port": port, "findings": ids}
                      for (host, port), ids in sorted(ports.items()) if len(ids) > 1],
        "excluded": [_listed(item, item.reasons) for item in excluded],
        "waiting": [{"proposal": fact(row["proposal_id"]), "action": fact(row["action"]),
                     "target": _target(row), "decision": fact(row["decision"]),
                     "reasons": [fact(one) for one in row["decision_reasons"] or ()],
                     "state": "awaiting_approval"} for row in waiting],
        "coverage": {
            "actions": actions, "unused": [_listed(item, (why,)) for item, why in unused],
            "scans": sorted(set(scans)),
            "no_evidence_of": sorted(set(rules.REGISTERED_ACTIONS)
                                     - {item.action for item in accepted}),
            "proposals": _both(
                "proposals", total=len(decisions), allow=decisions.count("ALLOW"),
                human=decisions.count("HUMAN_APPROVAL"), deny=decisions.count("DENY"),
                undecided=len(decisions) - sum(
                    decisions.count(one) for one in ("ALLOW", "HUMAN_APPROVAL", "DENY")))},
        "limits": [_both(name) for name in rules.LIMITS],
        "model_text": [_model_text(said[ident], ids) for ident, ids in written.items() if ids]
        + [_model_text(row, ["waiting"]) for row in waiting],
    }


def _listed(item: Item, reasons: Sequence[str]) -> dict[str, Any]:
    return {"evidence": fact(item.evidence_id), "action": fact(item.action or "unknown"),
            "collected_at": moment(item.collected_at), "reasons": list(reasons),
            "meaning": {lang: "；".join(rules.MEANING[one][lang] for one in reasons)
                        if lang == "zh" else "; ".join(rules.MEANING[one][lang] for one in reasons)
                        for lang in rules.LANGUAGES}}


def as_json(report: Mapping[str, Any]) -> str:
    return json.dumps(report, ensure_ascii=False, indent=2) + "\n"


# -- the Markdown ----------------------------------------------------------------------------------

def _line(one: Mapping[str, Any]) -> str:
    if one["size"] is None:
        return f"{one['name']}: {one['shown']}"
    masked = f"; redacted: {', '.join(one['redacted'])}" if one["redacted"] else ""
    return f"{one['name']} ({one['size']}{masked}): {one['shown']}"


def _block(*lines: str) -> list[str]:
    return [f"{FENCE}text", *lines, FENCE, ""]


def _table(heads: Sequence[str], body: Sequence[Sequence[Any]]) -> list[str]:
    return [f"| {' | '.join(heads)} |", "|" + "---|" * len(heads),
            *(f"| {' | '.join(map(str, row))} |" for row in body), ""]


def _cell(value: str, otherwise: str) -> str:
    """A fact in a table: as code when it is plain; a longer or quoted one is in the appendix."""
    return f"`{value}`" if _PLAIN.fullmatch(value) and len(value) <= 64 else otherwise


def markdown(report: Mapping[str, Any], lang: str) -> str:
    """The report in one language, from its JSON and nothing else."""
    say = {name: text[lang] for name, text in rules.TEXT.items()}
    out: list[str] = [
        f"# {say['title']}", "",
        *_table(["Engagement", _cell(report["engagement"], say["in_appendix"])], [
            [say["generated_at"], report["generated_at"]],
            [say["rules_version"], report["rules_version"]], [say["how"], say["how_text"]]]),
        f"## {say['read_first']}", "",
        *(f"- {text[lang]}" for text in report["summary"]["texts"].values()), ""]
    made = report["findings"]
    if made:
        out += _table([say["number"], say["observed"], say["target"], say["asset"]], [
            [one["id"], one["texts"][lang]["title"], _where(one, say),
             "none" if one["evidence"][0]["asset"] == "none"
             else _cell(one["evidence"][0]["asset"].split(" ")[0], say["in_appendix"])]
            for one in made])
    for group in rules.GROUPS:
        out += [f"## {say[group]}", ""]
        of = [one for one in made if one["group"] == group]
        for rule in dict.fromkeys(one["rule"] for one in of):
            out += _section([one for one in of if one["rule"] == rule], lang, say)
        if not of:
            out += [say["zero"], ""]

    out += [f"## {say['relations']}", "", say["relations_text"], ""]
    out += _block(*(f"host {one['host']}; port {one['port']}: {', '.join(one['findings'])}"
                    for one in report["relations"])) if report["relations"] else [say["zero"], ""]

    listed = [say["evidence"], say["action"], say["collected_at"], say["code"], say["meaning"]]
    out += [f"## {say['excluded']}", ""]
    if report["excluded"]:
        out += [say["excluded_text"], "", *_table(listed, _listing(report["excluded"], lang, say))]
    else:
        out += [say["zero"], ""]

    out += [f"## {say['waiting']}", ""]
    if report["waiting"]:
        out += [say["waiting_text"], ""]
        for one in report["waiting"]:
            out += _block(FACTS, f"proposal: {one['proposal']}", f"action: {one['action']}",
                          f"target: {one['target']}",
                          f"decision: {one['decision']}; reasons: {_joined(one['reasons'])}",
                          f"state: {one['state']}")
    else:
        out += [say["zero"], ""]

    out += _coverage(report, lang, say, listed)
    out += [f"## {say['appendix_facts']}", ""]
    if made:
        for one in made:
            out += _block(*_facts(one))
    else:
        out += [say["zero"], ""]
    out += [f"## {say['appendix_model']}", "", say["appendix_model_text"], ""]
    if report["model_text"]:
        for one in report["model_text"]:
            out += _block(MODEL, f"proposal {one['proposal']} ({_joined(one['findings'])})",
                          *map(_line, one["text"]))
    else:
        out += [say["zero"], ""]
    return "\n".join(out).rstrip("\n") + "\n"


def _joined(values: Sequence[str]) -> str:
    return ", ".join(values) if values else "none"


def _where(one: Mapping[str, Any], say: Mapping[str, str]) -> str:
    if one["host"] is None:
        return say["in_appendix"]
    where = _cell(one["host"], say["in_appendix"])
    return where if one["port"] is None else f"{where} {say['port']} {one['port']}"


def _section(items: Sequence[Mapping[str, Any]], lang: str, say: Mapping[str, str]) -> list[str]:
    """The items of one rule: what each one says and quotes, then once what the rule says of all."""
    text = items[0]["texts"][lang]
    out = [f"### {text['title']}", ""]
    for one in items:
        said = one["texts"][lang]
        out += [f"**{one['id']}** {' '.join([said['statement'], *said['more']])}", "",
                said["status"], "", say["reported"], "",
                *_block(REPORTED, *(map(_line, one["reported"]) if one["reported"] else ["none"]))]
    return [*out, f"**{say['cannot_say']}**", "", *(f"- {line}" for line in text["cannot_say"]), "",
            _space(lang).join((f"**{say['remediation']}**", _from(text, lang),
                               text["remediation"])), ""]


def _space(lang: str) -> str:
    return "" if lang == "zh" else " "


def _from(text: Mapping[str, str], lang: str) -> str:
    return f"（{text['remediation_from']}）" if lang == "zh" else f"({text['remediation_from']})"


def _listing(rows: Sequence[Mapping[str, Any]], lang: str, say: Mapping[str, str]) -> list[list]:
    return [[_cell(one["evidence"], say["in_appendix"]), _cell(one["action"], "unknown"),
             one["collected_at"], ", ".join(f"`{code}`" for code in one["reasons"]),
             one["meaning"][lang]] for one in rows]


def _coverage(report: Mapping[str, Any], lang: str, say: Mapping[str, str],
              listed: Sequence[str]) -> list[str]:
    coverage = report["coverage"]
    out = [f"## {say['coverage']}", ""]
    if coverage["actions"]:
        names = ("runs", "succeeded", "failed", "used", "unused", "excluded")
        out += _table([say["action"], *(say["excluded_count" if name == "excluded" else name]
                                        for name in names)],
                      [[_cell(one["action"], "unknown"), *(one[name] for name in names)]
                       for one in coverage["actions"]])
    else:
        out += [say["zero"], ""]
    out += [coverage["proposals"][lang], ""]
    if coverage["scans"]:
        out += [say["scans"], "", *_block(*coverage["scans"])]
    else:
        out += [say["no_scans"], ""]
    if coverage["no_evidence_of"]:
        note = f"（{say['no_rule']}）" if lang == "zh" else f" ({say['no_rule']})"
        missing = ", ".join(f"`{one}`{'' if rules.has_rule(one) else note}"
                            for one in coverage["no_evidence_of"])
        out += [say["not_run"] + _space(lang) + missing, ""]
    out += [f"**{say['unused']}**", ""]
    out += _table(listed, _listing(coverage["unused"], lang, say)) if coverage["unused"] \
        else [say["zero"], ""]
    return [*out, f"**{say['cannot']}**", "", *(f"- {one[lang]}" for one in report["limits"]), ""]


def _facts(one: Mapping[str, Any]) -> list[str]:
    lines = [FACTS, f"finding: {one['id']}", f"rule: {one['rule']}, {one['rules_version']}",
             f"group: {one['group']}",
             f"state: {one['state']}; {one['verification']}; severity: {one['severity']}",
             f"evidence strength: {one['evidence_strength']}", f"target: {one['target']}"]
    for evidence in one["evidence"]:
        lines += [f"evidence: {evidence['evidence']}",
                  *(f"  {name}: {value}" for name, value in evidence.items() if name != "evidence")]
    return lines
