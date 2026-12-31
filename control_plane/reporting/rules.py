"""The fixed rules, sentences and texts of the findings report (D69-REPORT).

Every sentence here is that of ``docs/D69_REPORT_RULES_V2.md``, word for word. A rule reads accepted
evidence only (:mod:`control_plane.reporting.gate`) and gives observations; those of one key become
one finding. The braces of a sentence are filled with the system's values and with nothing a
target, a tool or a model wrote as free text: a value of another type or form, and the rule does
not hold. What they wrote is handed on in ``reported``, for ``render`` to quote.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterator, Mapping
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import SplitResult, urlsplit

from control_plane.reporting.gate import Item

RULES_VERSION = "findings-rules v2"
WORTH, BACKGROUND = "worth_handling", "background"
GROUPS = (WORTH, BACKGROUND)
LANGUAGES = ("zh", "en")
#: Every action the platform has a tool for: the keys of ``ADAPTERS`` in
#: ``tool_gateway/registry.py``, which this package may not import. A cell of
#: ``tests/test_findings_report_v2.py`` holds the two equal.
REGISTERED_ACTIONS = (
    "ad.collect", "code.scan", "code.secrets", "dns.resolve", "http.fingerprint", "network.recon",
    "network.scan", "web.get", "web.post", "web.render",
)
SCAN_TYPES = ("connect", "version")
SUGGESTED_HEADERS = ("content-security-policy", "x-content-type-options", "referrer-policy")
FRAME, POLICY, HSTS = "x-frame-options", "content-security-policy", "strict-transport-security"

#: Why accepted evidence supports no finding.
NO_RULE = "no_rule_for_action"
NOT_HELD = "no_rule_held"
NOT_ATTRIBUTABLE = "port_not_attributable"
ZERO_ITEMS = "zero_items_or_unreadable"


@dataclass(frozen=True)
class Rule:
    ident: str
    group: str
    action: str
    title: Mapping[str, str]
    statement: Mapping[str, str]
    remediation: Mapping[str, str]
    cannot_say: Mapping[str, tuple[str, ...]]


@dataclass(frozen=True)
class Seen:
    """One rule held for one piece of evidence."""

    rule: str
    key: tuple[Any, ...]
    item: Item
    values: Mapping[str, Any]
    #: (name, value) as the target or a tool wrote it; quoted, never put into a sentence.
    reported: tuple[tuple[str, Any], ...] = ()
    #: Names of fixed additions of :data:`TEXT`, with their number if they have one.
    more: tuple[tuple[str, int | None], ...] = ()
    #: What the system read, for the appendix; numbers and names of this module only.
    observed: str = "none"
    names: tuple[str, ...] = ()


@dataclass(frozen=True)
class Finding:
    rule: Rule
    seen: tuple[Seen, ...] = field(default=())        # the newest first

    @property
    def latest(self) -> Seen:
        return self.seen[0]


RULES: dict[str, Rule] = {
    "R1": Rule(
        "R1", BACKGROUND, "network.scan",
        title={"zh": "可連線的埠",
               "en": "A port that can be reached"},
        statement={"zh": ("在 {time}，從掃描工具所在的網路，可以連到 {host} 的 {protocol} "
                          "{port} 埠。"),
                   "en": ("At {time}, {protocol} port {port} on {host} accepted a connection "
                          "from the scanner's network.")},
        remediation={"zh": ("確認這個埠是否需要讓這個網路連線。不需要就停用該服務，或限制可以"
                            "連線的來源。"),
                     "en": ("Confirm whether this port needs to be reachable from this "
                            "network. If not, disable the service or restrict the sources "
                            "that may connect.")},
        cannot_say={
            "zh": (
                "現在是否仍開放，或從其他網路是否連得到。",
                "埠上是什麼服務（服務名是工具依埠號或回應推測的，只放引用區）。",
                "這個埠不該開放。",
                "沒列出的埠是關閉的；只掃了 `ports` 指定的範圍。",
            ),
            "en": (
                "That the port is still open, or that it can be reached from other networks.",
                ("What service is on the port (the service name is the tool's guess from the "
                 "port number or the answer, and is only quoted)."),
                "That this port should not be open.",
                "That ports not listed are closed; only the range in `ports` was scanned.",
            ),
        }),
    "R2": Rule(
        "R2", WORTH, "web.get",
        title={"zh": "以未加密的 HTTP 回應",
               "en": "An answer over unencrypted HTTP"},
        statement={"zh": ("在 {time}，{host} 的 {port} 埠對一個未加密的 HTTP 要求作出回應，狀"
                          "態碼 {status_code}。"),
                   "en": ("At {time}, {host} answered an unencrypted HTTP request on port "
                          "{port} with status {status_code}.")},
        remediation={"zh": "為這個服務提供 HTTPS，並讓 HTTP 要求改走 HTTPS。",
                     "en": "Offer this service over HTTPS and move HTTP requests to it."},
        cannot_say={
            "zh": (
                "這個服務是否也提供 HTTPS。",
                "有沒有敏感資料經過，或有沒有人攔截。",
            ),
            "en": (
                "Whether this service also offers HTTPS.",
                "Whether sensitive data passed, or whether anyone intercepted it.",
            ),
        }),
    "R3": Rule(
        "R3", WORTH, "web.get",
        title={"zh": "回應標頭帶有產品資訊",
               "en": "A response header with product information"},
        statement={"zh": ("在 {time}，{host} 的 {port} 埠的回應帶有說明產品的標頭。標頭名稱與"
                          "內容是目標自己寫的，原樣列在引用區。"),
                   "en": ("At {time}, a response from {host} port {port} carried a header "
                          "that describes a product. The header's name and value were written "
                          "by the target and are quoted below.")},
        remediation={"zh": "減少回應標頭中的產品與版本資訊。這只減少揭露，不能取代更新。",
                     "en": ("Reduce the product and version information in response headers. "
                            "This only limits disclosure; it does not replace updating.")},
        cannot_say={
            "zh": (
                "標頭內容是真的，或版本是對的。",
                "這個版本有漏洞、過期或需要更新。",
                "是哪一層送出的（可能是前端代理或負載平衡器）。",
                "標頭裡一定有版本號（可能只有產品名）。",
            ),
            "en": (
                "That the header's content is true, or that the version is right.",
                "That this version is vulnerable, out of date or needs updating.",
                "Which layer sent it (it may be a proxy or a load balancer in front).",
                "That the header has a version number (it may have a product name only).",
            ),
        }),
    "R4": Rule(
        "R4", WORTH, "http.fingerprint",
        title={"zh": "工具辨識到帶版本的元件",
               "en": "A component with a version, as a tool reads it"},
        statement={"zh": ("比對工具讀了 {host} 的 {port} 埠先前的一個回應，判斷其中有一個帶版"
                          "本的元件。元件名稱與版本列在引用區。"),
                   "en": ("A matching tool read an earlier response from {host} port {port} "
                          "and reported a component with a version. The name and version are "
                          "quoted below.")},
        remediation={"zh": "先向系統負責人確認元件與版本是否屬實，再依供應者的支援狀態維護。",
                     "en": ("Confirm the component and its version with the system's owner "
                            "first, then maintain it according to the supplier's support "
                            "status.")},
        cannot_say={
            "zh": (
                "元件確實存在，或版本正確。",
                "有已知漏洞；本平台沒有漏洞資料來源。",
                "這是獨立的第二個證據：它讀的是同一個回應，所以不能拿來加強回應標頭那一類的發現。",
                "工具給的信心數字是機率；那是工具自己的數字，有給才列出。",
            ),
            "en": (
                "That the component is really there, or that the version is right.",
                ("That there is a known vulnerability; this platform has no source of "
                 "vulnerability data."),
                ("That this is a second, independent piece of evidence: it reads the same "
                 "response, so it cannot support the findings about response headers."),
                ("That the confidence number a tool gives is a probability; it is the tool's own "
                 "number and is listed only when the tool gives one."),
            ),
        }),
    "R5": Rule(
        "R5", WORTH, "web.get",
        title={"zh": "回應缺少建議的標頭",
               "en": "Suggested headers that a response did not show"},
        statement={"zh": "在 {time}，{host} 的 {port} 埠的這一個網頁回應，沒有看到下列標頭：",
                   "en": ("At {time}, this one page response from {host} port {port} did not "
                          "show these headers:")},
        remediation={"zh": "依網站的需要設定缺少的標頭，並先在測試環境確認不影響功能。",
                     "en": ("Set the missing headers as the site needs, and check in a test "
                            "environment first that nothing breaks.")},
        cannot_say={
            "zh": (
                "其他頁面也缺少。",
                "因此可以被攻擊；缺少標頭不等於有漏洞。",
                "有的標頭就設定正確；只看有沒有，不看內容。",
                "目標一定沒送：格式不合、讀不懂的標頭行不會被計數，所以只寫「沒有看到」。",
            ),
            "en": (
                "That other pages lack them too.",
                "That an attack is therefore possible; a missing header is not a vulnerability.",
                ("That the headers that are there are set correctly; only their presence is "
                 "looked at, not their content."),
                ("That the target certainly did not send them: header lines of a wrong form "
                 "that cannot be read are not counted, so it only says \"did not show\"."),
            ),
        }),
    "R6": Rule(
        "R6", BACKGROUND, "dns.resolve",
        title={"zh": "名稱解析結果",
               "en": "The answer to a name lookup"},
        statement={"zh": ("在 {time}，指定的名稱伺服器對 {host} 回了位址，共 {count} 個。位址"
                          "列在引用區。"),
                   "en": ("At {time}, the specified name server answered for {host} with "
                          "{count} address(es), quoted below.")},
        remediation={"zh": "無",
                     "en": "None"},
        cannot_say={
            "zh": (
                "位址屬於這個客戶，或在授權範圍內。",
                "其他名稱伺服器會給同樣的答案。",
                "這是一個弱點；它只是背景資料。",
                "沒有答案就代表名稱不存在。",
            ),
            "en": (
                ("That the addresses belong to this customer, or are within the authorized scope."),
                "That another name server would answer the same.",
                "That this is a weakness; it is background only.",
                "That a name without an answer does not exist.",
            ),
        }),
    "R7": Rule(
        "R7", WORTH, "code.secrets",
        title={"zh": "疑似秘密的位置",
               "en": "Places that may hold a secret"},
        statement={"zh": ("秘密掃描工具在這個儲存庫回報 {count} 個符合規則的位置。本報告不含任"
                          "何秘密的內容。"),
                   "en": ("The secret scanner reported {count} place(s) in this repository "
                          "that match its rules. This report contains no secret value.")},
        remediation={"zh": ("由負責人逐一確認。確認是真的秘密時，先撤銷並更換，再改由秘密管理"
                            "方式提供；只從程式碼刪除不夠，因為提交歷史仍會保留。"),
                     "en": ("Have the owner check each place. If a secret is real, revoke and "
                            "replace it first, then supply it through secret management; "
                            "deleting it from the code is not enough, because the commit "
                            "history keeps it.")},
        cannot_say={
            "zh": (
                "那是真的秘密，或仍然有效。",
                "有人用過。",
                "沒列出的位置沒有秘密。",
            ),
            "en": (
                "That it is a real secret, or that it is still valid.",
                "That anyone has used it.",
                "That places not listed hold no secret.",
            ),
        }),
    "R8": Rule(
        "R8", WORTH, "code.scan",
        title={"zh": "靜態掃描項目",
               "en": "Items of the static scan"},
        statement={"zh": ("靜態掃描工具依一條規則回報了 {count} 個位置。規則名稱、位置與工具自"
                          "報的嚴重度列在引用區。"),
                   "en": ("The static scanner reported {count} location(s) for one rule. The "
                          "rule's name, the locations and the severity the tool reported are "
                          "quoted below.")},
        remediation={"zh": "由熟悉這段程式的人逐項確認。成立的才修正，不成立的記錄理由。",
                     "en": ("Have someone who knows the code check each item. Fix those that "
                            "hold and record why the others do not.")},
        cannot_say={
            "zh": (
                "那是真的弱點，或可以被利用。",
                "工具自報的嚴重度就是本報告的嚴重度；本報告仍是 `not_rated`。",
                ("沒有項目就代表程式沒問題。工具輸出讀不懂時，view 也會是 0 筆，兩者分不出來，"
                 "所以 0 筆時不寫任何話，只在涵蓋範圍註明。"),
            ),
            "en": (
                "That it is a real weakness, or that it can be exploited.",
                ("That the severity the tool reported is this report's severity; this report "
                 "still says `not_rated`."),
                ("That no items means the code is free of problems. When the tool's output "
                 "cannot be read the view has 0 items too, and the two cannot be told apart; "
                 "so with 0 items nothing is said here, and it is only noted in the coverage."),
            ),
        }),
}

# -- reading a value: its type and form, or None ---------------------------------------------------

_HOST = re.compile(r"[0-9A-Za-z:](?:[0-9A-Za-z._:-]*[0-9A-Za-z:])?")


def _int(value: Any, low: int, high: int | None = None) -> int | None:
    if type(value) is not int or value < low or (high is not None and value > high):
        return None
    return value


def _strings(value: Any) -> list[str] | None:
    """A list of strings; missing is an empty one; anything else is None."""
    if value is None:
        return []
    if not isinstance(value, list) or not all(isinstance(one, str) for one in value):
        return None
    return value


def identity(item: Item) -> tuple[str, str] | None:
    """(type, value) of the proposal's target as it was made canonical and authorized."""
    target = item.proposal["target"] if item.proposal else None
    found = target.get("logical_identity") if isinstance(target, Mapping) else None
    if not isinstance(found, Mapping):
        return None
    kind, value = found.get("type"), found.get("value")
    return (kind, value) if isinstance(kind, str) and isinstance(value, str) else None


def host(item: Item) -> str | None:
    """The one host the action was for: an address or a name, never a range."""
    found = identity(item)
    if found is None or found[0] not in ("ip", "fqdn") or not _HOST.fullmatch(found[1]):
        return None
    return found[1]


def _repo(item: Item) -> str | None:
    found = identity(item)
    return found[1] if found and found[0] == "repo" and found[1] else None


def web(item: Item) -> tuple[SplitResult, str, int] | None:
    """The URL that was carried out, its host (which has to be the authorized one) and its port."""
    url, name = item.params.get("url"), host(item)
    if not isinstance(url, str) or name is None:
        return None
    try:
        parts = urlsplit(url)
        port = parts.port if parts.port is not None else {"http": 80, "https": 443}[parts.scheme]
    except (ValueError, KeyError):
        return None
    if parts.scheme not in ("http", "https") or (parts.hostname or "") != name.lower():
        return None
    return (parts, name, port) if _int(port, 1, 65535) else None


def _headers(item: Item) -> dict[str, str] | None:
    found = item.view.get("headers")
    if not isinstance(found, Mapping) or not all(isinstance(v, str) for v in found.values()):
        return None
    return dict(found)


def scan_covers_a_range(item: Item) -> bool:
    found = identity(item)
    return found is None or found[0] not in ("ip", "fqdn")


# -- the rules -------------------------------------------------------------------------------------

def open_port(item: Item) -> Iterator[Seen]:
    name, view = host(item), item.view
    if (name is None or item.params.get("scan_type") not in SCAN_TYPES
            or len(_strings(view.get("hosts")) or ()) != 1
            or not isinstance(view.get("open_ports"), list)):
        return
    for entry in view["open_ports"]:
        if not isinstance(entry, Mapping) or entry.get("state") != "open":
            continue
        port, service = _int(entry.get("port"), 1, 65535), entry.get("service")
        if port is None or entry.get("protocol") != "tcp":
            continue
        yield Seen("R1", (name, port, "tcp"), item,
                   {"host": name, "port": port, "protocol": "tcp"},
                   (("service name", service),) if isinstance(service, str) and service else (),
                   observed=f"open tcp {port}")


def plaintext(item: Item) -> Iterator[Seen]:
    found, status = web(item), _int(item.view.get("status_code"), 100, 599)
    if found is None or status is None or found[0].scheme != "http" or 300 <= status <= 399:
        return
    yield Seen("R2", found[1:], item, {"host": found[1], "port": found[2], "status_code": status},
               observed=f"http, status {status}")


def product_header(item: Item) -> Iterator[Seen]:
    found, headers = web(item), _headers(item)
    if found is None or headers is None:
        return
    for name in ("server", "x-powered-by"):
        if headers.get(name):
            yield Seen("R3", (*found[1:], name, headers[name]), item,
                       {"host": found[1], "port": found[2]},
                       (("header name", name), ("header value", headers[name])),
                       observed=f"header {name}")


def component(item: Item) -> Iterator[Seen]:
    found, plugins = web(item), item.view.get("plugins")
    if found is None or item.view.get("parsed") is not True or not isinstance(plugins, list):
        return
    for plugin in plugins:
        if not isinstance(plugin, Mapping) or not isinstance(plugin.get("name"), str):
            continue
        versions, certainty = _strings(plugin.get("version")), _int(plugin.get("certainty"), 0, 100)
        if not plugin["name"] or not versions:
            continue
        yield Seen("R4", (*found[1:], plugin["name"]), item, {"host": found[1], "port": found[2]},
                   (("component name", plugin["name"]), ("version", versions),
                    *((("certainty", certainty),) if certainty is not None else ())),
                   observed=f"versions {len(versions)}")


def missing_headers(item: Item) -> Iterator[Seen]:
    found, headers, view = web(item), _headers(item), item.view
    kind = view.get("content_type")
    if (found is None or headers is None or _int(view.get("status_code"), 200, 299) is None
            or not isinstance(kind, str) or not kind.lower().startswith("text/html")
            or _int(view.get("dropped_headers"), 0, 0) is None):
        return
    missing = [name for name in SUGGESTED_HEADERS if name not in headers]
    if FRAME not in headers and POLICY not in headers:
        missing.append(FRAME)
    if found[0].scheme == "https" and HSTS not in headers:
        missing.append(HSTS)
    if missing:
        yield Seen("R5", (*found[1:], found[0].path or "/"), item,
                   {"host": found[1], "port": found[2]}, names=tuple(missing),
                   observed=f"not shown: {','.join(missing)}")


def resolved(item: Item) -> Iterator[Seen]:
    name, view = host(item), item.view
    records = view.get("records")
    if (name is None or identity(item)[0] != "fqdn" or not isinstance(records, list)
            or _int(view.get("dropped_values"), 0, 0) is None
            or _int(view.get("unparsable_lines"), 0, 0) is None):
        return
    asked, addresses = name.lower().rstrip("."), []
    for record in records:
        if not isinstance(record, Mapping) or not isinstance(record.get("host"), str):
            return
        if record["host"].lower().rstrip(".") != asked:
            continue
        for key in ("a", "aaaa"):
            values = _strings(record.get(key))
            if values is None:
                return
            addresses += [value for value in values if value not in addresses]
    if addresses:
        yield Seen("R6", (asked,), item, {"host": name, "count": len(addresses)},
                   (("addresses", addresses),), observed=f"addresses {len(addresses)}")


def _listed(view: Mapping[str, Any]) -> tuple[int, list[Mapping[str, Any]]] | None:
    count, listed = _int(view.get("finding_count"), 1), view.get("notable_findings")
    if (count is None or not isinstance(listed, list)
            or not all(isinstance(one, Mapping) for one in listed)):
        return None
    return count, listed


def secret_places(item: Item) -> Iterator[Seen]:
    repo, view = _repo(item), item.view
    found, omitted = _listed(view), _int(view.get("omitted_findings"), 0)
    if repo is None or found is None or view.get("scan_complete") is not True or omitted is None:
        return
    more = (("not_listed", omitted),) if omitted else ()
    if view.get("history_complete") is not True:
        more += (("history_incomplete", None),)
    yield Seen("R7", (repo,), item, {"count": found[0]},
               tuple(("place", {key: one.get(key) for key in
                                ("rule_id", "path", "start_line", "commit")}) for one in found[1]),
               more, observed=f"places {found[0]}")


def static_items(item: Item) -> Iterator[Seen]:
    repo, found = _repo(item), _listed(item.view)
    if repo is None or found is None or not found[1]:
        return
    if not all(isinstance(one.get("check_id"), str) and one["check_id"] for one in found[1]):
        return
    omitted = found[0] - len(found[1])
    more = (("not_listed_all_rules", omitted),) if omitted > 0 else ()
    for check in dict.fromkeys(one["check_id"] for one in found[1]):
        places = [one for one in found[1] if one["check_id"] == check]
        yield Seen("R8", (repo, check), item, {"count": len(places)},
                   (("rule name", check),
                    *(("location", {key: one.get(key) for key in
                                    ("path", "start_line", "end_line", "severity")})
                      for one in places)), more, observed=f"locations {len(places)}")


READS: dict[str, Callable[[Item], Iterator[Seen]]] = {
    "R1": open_port, "R2": plaintext, "R3": product_header, "R4": component,
    "R5": missing_headers, "R6": resolved, "R7": secret_places, "R8": static_items,
}


def findings(items: list[Item]) -> tuple[list[Finding], list[tuple[Item, str]]]:
    """The findings of accepted evidence, those worth handling first, and the accepted evidence
    that supports none, with why."""
    kept: dict[tuple[Any, ...], list[Seen]] = {}
    unused = []
    for item in items:
        seen = [one for ident, rule in RULES.items() if rule.action == item.action
                for one in READS[ident](item)]
        for one in seen:
            held = kept.setdefault((one.rule, *one.key), [])
            if all(before.item is not item for before in held):
                held.append(one)
        if not seen:
            unused.append((item, _why_unused(item)))
    made = [Finding(RULES[key[0]], tuple(sorted(
        held, key=lambda one: (one.item.collected_at, one.item.evidence_id), reverse=True)))
        for key, held in kept.items()]
    return sorted(made, key=_place), unused


def _place(one: Finding) -> tuple[Any, ...]:
    """By group, rule, where and when; a path or a name that others wrote comes last."""
    where = one.latest.values.get("host") or one.latest.key[0], one.latest.values.get("port") or 0
    item = one.latest.item
    return (GROUPS.index(one.rule.group), one.rule.ident, *where, item.collected_at,
            item.evidence_id, one.latest.key)


def has_rule(action: str | None) -> bool:
    return action in {rule.action for rule in RULES.values()}


def _why_unused(item: Item) -> str:
    if not has_rule(item.action):
        return NO_RULE
    if item.action == RULES["R1"].action and scan_covers_a_range(item):
        return NOT_ATTRIBUTABLE
    if item.action == RULES["R8"].action and item.view.get("finding_count") == 0:
        return ZERO_ITEMS
    return NOT_HELD


# -- the report's own fixed texts ------------------------------------------------------------------

#: name: {language: text}. Section 3 of that document has the same, word for word.
TEXT: dict[str, dict[str, str]] = {
    "title": {"zh": "發現彙整報告", "en": "Findings report"},
    "generated_at": {"zh": "產生時間", "en": "Made at"},
    "rules_version": {"zh": "規則表版本", "en": "Rule table"},
    "how": {"zh": "讀取方式", "en": "How it was read"},
    "how_text": {"zh": "資料庫唯讀；未呼叫模型；未對目標發出任何要求",
                 "en": "Database read-only; no model called; no request sent to any target"},
    "read_first": {"zh": "先看這裡", "en": "Read this first"},
    "counts": {
        "zh": "符合規則的項目：值得處理 {worth_handling} 條，背景觀察 {background} 條。"
              "分組來自規則表，不是嚴重度。",
        "en": "Items that match a rule: {worth_handling} worth handling, {background} background. "
              "The groups come from the rule table and are not a severity."},
    "states": {
        "zh": "每一條都是 candidate，都沒有經過驗證；嚴重度一律 not_rated。"
              "本報告不判斷有沒有漏洞，也不判斷影響大小。",
        "en": "Every item is a candidate and none has been verified; every severity is not_rated. "
              "This report does not judge whether there is a vulnerability, or how large an "
              "impact is."},
    "open_ends": {
        "zh": "被排除的證據 {excluded} 筆；等人核可的提案 {waiting} 個；"
              "沒有成功的執行 {failed} 次。只要其中一項不是 0，這份報告就不完整。",
        "en": "Evidence excluded: {excluded}; proposals waiting for a person: {waiting}; runs that "
              "did not succeed: {failed}. If any of these is not 0, this report is incomplete."},
    "unlisted": {"zh": "沒有列出的東西，不代表安全。",
                 "en": "That something is not listed does not mean it is safe."},
    "no_findings": {"zh": "沒有符合規則的項目，不代表安全。",
                    "en": "No item matches a rule. That does not mean it is safe."},
    "zero": {"zh": "0 筆。", "en": "0 entries."},
    "number": {"zh": "編號", "en": "No."},
    "observed": {"zh": "觀察到什麼", "en": "What was observed"},
    "target": {"zh": "目標", "en": "Target"},
    "asset": {"zh": "資產", "en": "Asset"},
    "in_appendix": {"zh": "見附錄 A", "en": "see Appendix A"},
    "port": {"zh": "埠", "en": "port"},
    "worth_handling": {"zh": "值得處理", "en": "Worth handling"},
    "background": {"zh": "背景觀察", "en": "Background"},
    "status": {"zh": "狀態 candidate；未經驗證（not verified）；嚴重度未評定（not_rated）。",
               "en": "Status: candidate. Not verified. Severity: not_rated."},
    "reported": {"zh": "目標或工具自報的值（未驗證）：",
                 "en": "What the target or a tool reported (not verified):"},
    "cannot_say": {"zh": "這一節的項目不能說明：",
                   "en": "What the items of this section do not say:"},
    "remediation": {"zh": "修補方向", "en": "Direction for a repair"},
    "from_table": {"zh": "來自規則表，不是證據。", "en": "From the rule table, not from evidence."},
    "not_listed": {"zh": "另有 {n} 個位置沒有列出。", "en": "{n} more place(s) are not listed."},
    "not_listed_all_rules": {
        "zh": "這次掃描的所有規則合計，另有 {n} 個位置沒有列出。",
        "en": "Over all rules of this scan, {n} more location(s) are not listed."},
    "history_incomplete": {"zh": "提交歷史不完整或不明。",
                           "en": "The commit history is incomplete or unknown."},
    "relations": {"zh": "觀察到的暴露關係", "en": "Exposure that was observed"},
    "relations_text": {
        "zh": "這裡只並列同一台主機、同一個埠上觀察到的項目，不是已證實的攻擊路徑。",
        "en": "Items seen on the same port of the same host are only put side by side here. This "
              "is not a proven attack path."},
    "excluded": {"zh": "排除的證據及原因", "en": "Evidence excluded, and why"},
    "excluded_text": {"zh": "以下證據沒有通過檢查，沒有用來支持任何一條。",
                      "en": "This evidence did not pass the checks and supports no item."},
    "waiting": {"zh": "待核可的提案", "en": "Proposals waiting for approval"},
    "waiting_text": {"zh": "以下提案在等人核可，尚未執行。",
                     "en": "These proposals wait for a person and have not been carried out."},
    "coverage": {"zh": "涵蓋範圍與限制", "en": "Coverage and limits"},
    "evidence": {"zh": "證據", "en": "Evidence"},
    "action": {"zh": "動作", "en": "Action"},
    "collected_at": {"zh": "收集時間", "en": "Collected at"},
    "code": {"zh": "原因碼", "en": "Reason code"},
    "meaning": {"zh": "意思", "en": "Meaning"},
    "runs": {"zh": "執行", "en": "Runs"},
    "succeeded": {"zh": "成功", "en": "Succeeded"},
    "failed": {"zh": "未成功", "en": "Not succeeded"},
    "used": {"zh": "支持了項目的證據", "en": "Evidence that supports an item"},
    "unused": {"zh": "採用但沒有支持項目的證據", "en": "Evidence accepted that supports no item"},
    "excluded_count": {"zh": "排除的證據", "en": "Evidence excluded"},
    "proposals": {
        "zh": "提案共 {total} 個：ALLOW {allow}、HUMAN_APPROVAL {human}、DENY {deny}、"
              "沒有決定 {undecided}。",
        "en": "Proposals: {total}. ALLOW {allow}, HUMAN_APPROVAL {human}, DENY {deny}, "
              "undecided {undecided}."},
    "scans": {"zh": "埠掃描只涵蓋下面列出的範圍；其他主機與埠的狀態不明。",
              "en": "The port scans cover only the ranges below; the state of other hosts and "
                    "ports is unknown."},
    "no_scans": {"zh": "沒有採用任何埠掃描的證據；主機與埠的狀態不明。",
                 "en": "No evidence of a port scan was accepted; the state of hosts and ports is "
                       "unknown."},
    "not_run": {"zh": "下列動作沒有採用任何證據，因此沒有這類結果：",
                "en": "No evidence of these actions was accepted, so there is no result of their "
                      "kind:"},
    "no_rule": {"zh": "沒有對應規則", "en": "no matching rule"},
    "cannot": {"zh": "本報告做不到的事", "en": "What this report cannot do"},
    "cannot_verify": {"zh": "不驗證任何一條，也沒有獨立的驗證者。",
                      "en": "It verifies no item, and there is no independent verifier."},
    "cannot_known": {"zh": "不比對已知漏洞；平台沒有漏洞資料來源。",
                     "en": "It compares nothing with known vulnerabilities; the platform has no "
                           "source of vulnerability data."},
    "cannot_rate": {"zh": "不評定嚴重度、業務影響或可利用性。",
                    "en": "It rates no severity, business impact or exploitability."},
    "cannot_trust": {"zh": "目標自己寫的內容可能是假的；報告只引用，不採信。",
                     "en": "What a target writes about itself may be false; this report quotes it "
                           "and does not rely on it."},
    "appendix_facts": {"zh": "附錄 A：系統事實", "en": "Appendix A: facts of the system"},
    "appendix_model": {"zh": "附錄 B：模型寫的文字", "en": "Appendix B: what a model wrote"},
    "appendix_model_text": {
        "zh": "以下文字由模型寫成，不可信；它沒有決定任何一條是否成立、嚴重度或排序。",
        "en": "A model wrote this text; it is not to be trusted. It decided neither whether an "
              "item holds nor its severity nor its place."},
}
LIMITS = ("cannot_verify", "cannot_known", "cannot_rate", "cannot_trust")

#: What each reason code means. Section 4 of the same document, word for word.
MEANING: dict[str, dict[str, str]] = {
    "run_not_found": {"zh": "找不到產生它的執行", "en": "the run that made it is not found"},
    "proposal_not_found": {"zh": "找不到對應的提案", "en": "its proposal is not found"},
    "capability_not_found": {"zh": "找不到執行時的授權憑證",
                             "en": "the capability of the run is not found"},
    "another_engagement": {"zh": "與它相連的紀錄屬於另一個 engagement",
                           "en": "a record it hangs on is of another engagement"},
    "run_not_succeeded": {"zh": "執行沒有成功", "en": "the run did not succeed"},
    "capability_of_another_proposal": {"zh": "授權憑證屬於另一個提案",
                                       "en": "the capability is of another proposal"},
    "decision_not_allowed": {"zh": "政策決定不是允許", "en": "the policy did not allow it"},
    "approval_not_recorded": {"zh": "需要人核可，但找不到這個提案的核可",
                              "en": "a person had to approve, and no approval of it is found"},
    "scope_object_not_found": {"zh": "找不到授權的範圍物件",
                               "en": "the scope object that authorized it is not found"},
    "provenance_incomplete": {"zh": "來源紀錄不完整", "en": "its provenance is not complete"},
    "produced_edge_not_found": {"zh": "來源紀錄沒有「這次執行產生這筆證據」",
                                "en": "the provenance does not say that the run made it"},
    "raw_file_not_found": {"zh": "找不到或讀不到原始檔",
                           "en": "the raw file is not there or cannot be read"},
    "raw_sha256_differs": {"zh": "原始檔與紀錄的 sha256 不同",
                           "en": "the raw file's sha256 is not the recorded one"},
    "audit_record_not_found": {"zh": "稽核紀錄裡沒有剛好一筆",
                               "en": "the audit log does not have exactly one record of it"},
    "audit_sha256_differs": {"zh": "稽核紀錄的 sha256 不同",
                             "en": "the audit log's sha256 is another one"},
    "not_marked_untrusted": {"zh": "內容沒有標明不可信",
                             "en": "its content is not marked as untrusted"},
    "view_failed": {"zh": "工具輸出無法解讀", "en": "the tool's output could not be read"},
    "output_truncated": {"zh": "工具輸出被截斷，內容不完整",
                         "en": "the tool's output was cut and is not whole"},
    "egress_proxy_answer": {"zh": "回應來自平台自己的代理，不是目標",
                            "en": "the platform's own proxy answered, not the target"},
    "source_not_found": {"zh": "找不到它讀取的那一筆回應",
                         "en": "the response it read is not found"},
    "source_is_not_web_get": {"zh": "它讀取的不是 web.get 的回應",
                              "en": "what it read is not a web.get response"},
    "source_differs": {"zh": "它讀取的回應與紀錄的 sha256 不同",
                       "en": "the response it read has another sha256"},
    "source_excluded": {"zh": "它讀取的那一筆回應已被排除",
                        "en": "the response it read is itself excluded"},
    NO_RULE: {"zh": "規則表沒有讀取這種動作的規則", "en": "no rule reads this action"},
    NOT_HELD: {"zh": "沒有規則的條件成立", "en": "the conditions of no rule hold"},
    NOT_ATTRIBUTABLE: {"zh": "掃描的是網段，無法判斷哪個埠屬於哪台主機",
                       "en": "a range was scanned; which host a port belongs to is not recorded"},
    ZERO_ITEMS: {"zh": "0 筆；分不出是沒有項目，還是工具輸出讀不懂",
                 "en": "0 items; no items and unreadable output cannot be told apart"},
}
