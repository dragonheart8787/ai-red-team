# ruff: noqa: E501  -- the edits quote source lines verbatim; they must match exactly
"""The mutations of R46 (plan items 292-293), as runnable checks (``mutation_check.py``).

``python scripts/mutations_r46.py --list`` names them. The table they are held against is the
pre-registered block of ``tests/test_r46_numeric_names.py``.

Not here, because they change nothing that can be observed: leaving out ``_is_address`` after the
encoding (an IPv4 address ends in a number and an IPv6 one has no valid label), or the check at the
beginning (the same, now that the end is checked). Both checks are kept.
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from mutation_check import Edit, Mutation, main  # noqa: E402

TABLE = "tests/test_r46_numeric_names.py"
TARGET = "control_plane/canonicalizer/target.py"
CONTAINMENT = "control_plane/canonicalizer/containment.py"
HISTORY = "control_plane/api/discovery_history.py"
APPROVALS = "control_plane/api/approvals.py"
APPROVED = "control_plane/api/approved_dispatch.py"
WORKER = "agents/llm/worker_base.py"
DNSX = "tool_gateway/adapters/dnsx.py"
HTTP = "tool_gateway/adapters/_http.py"

F1 = "test_F1_a_name_that_ends_in_a_number_is_refused"
F4 = "test_F4_no_spelling_inet_aton_reads_is_taken"
F5 = "test_F5_address_spelled_is_inet_atons_answer"
U1 = "test_U1_a_urls_host_is_held_to_it"
S1 = "test_S1_a_scope_object_of_such_a_value_is_not_registered"
S3 = "test_S3_a_stored_one_covers_nothing"
C1 = "test_C1_a_pages_host_that_is_refused_is_in_nothing"
L1 = "test_L1_one_that_waits_is_listed_cannot_be_approved_and_can_be_denied"
L2 = "test_L2_one_approved_before_is_closed_and_not_run"
L3 = "test_L3_one_in_any_other_stage_runs_nothing_and_breaks_nothing"
L4 = "test_L4_one_in_the_history_refuses_the_next_with_a_code"
A1 = "test_A1_dnsx_refuses_it"
A2 = "test_A2_dnsx_keeps_its_own_checks"
A3 = "test_A3_the_http_adapters_refuse_it"
W1 = "test_W1_a_page_that_spells_the_address_names_it"
W3 = "test_W3_but_such_a_spelling_establishes_nothing"
D1 = "test_D1_no_digest_of_a_role_changes"
D2 = "test_D2_the_text_of_the_rule_is_the_same"

CHECK = "    if _reads_as_address(name):\n"                  # re-anchored by plan item 298
RULE = "    return _is_address(name) or _NUMBER.fullmatch(name.rsplit(\".\", 1)[-1]) is not None\n"
REFUSED_CONTAINMENT = "        host_type, host_value = url_host(child_value)\n        if host_type is None:\n            return False\n"


def one(ident, summary, targets, path, old, new, **extra):
    return Mutation(ident, summary, (TABLE,), edits=(Edit(path, old, new),), targets=targets,
                    **extra)


CATALOGUE = [
    one("R46-1", "the check is made on what came in, before the encoding", (F1, U1), TARGET,
        CHECK, "    if _reads_as_address(host):\n"),
    one("R46-2", "all digits are looked for and 0x is not", (F1, F4), TARGET,
        "re.compile(r\"[0-9]+|0x[0-9a-f]*\")", "re.compile(r\"[0-9]+\")"),
    one("R46-3", "the first label is looked at, not the last", (F1, U1), TARGET,
        RULE, "    return _is_address(name) or _NUMBER.fullmatch(name.split(\".\", 1)[0]) is not None\n"),
    one("R46-4", "0x with no digit after it is a name", (F1,), TARGET,
        "|0x[0-9a-f]*\")", "|0x[0-9a-f]+\")"),
    one("R46-5", "0x is looked for and all digits are not", (F1, F4), TARGET,
        "re.compile(r\"[0-9]+|0x[0-9a-f]*\")", "re.compile(r\"0x[0-9a-f]*\")"),
    one("R46-6", "only what is an address is refused", (F1, F4), TARGET,
        RULE, "    return _is_address(name)\n"),
    one("R46-7", "a url's host the canonicalizer refuses is taken as it is", (U1,), TARGET,
        "        host = normalize_fqdn(parts.hostname)\n", "        host = parts.hostname\n"),
    one("R46-8", "a wildcard's rest is not normalized", (S1,), TARGET,
        "            return \"*.\" + normalize_fqdn(text[2:])\n", "            return text\n"),
    one("R46-9", "a stored scope value that does not parse is as good as another", (S3,), TARGET,
        "    except CanonicalizationError:\n        return False\n    return True\n",
        "    except CanonicalizationError:\n        return True\n    return True\n"),
    one("R46-10", "a refused host of a url is a name after all", (C1,), CONTAINMENT,
        "        return \"fqdn\", normalize_fqdn(hostname)\n    except CanonicalizationError:\n        return None, None\n",
        "        return \"fqdn\", normalize_fqdn(hostname)\n    except CanonicalizationError:\n        return \"fqdn\", hostname\n"),
    one("R46-11", "containment passes over a url whose host is refused", (C1,), CONTAINMENT,
        REFUSED_CONTAINMENT, REFUSED_CONTAINMENT.replace("return False", "return True")),
    one("R46-12", "a stored target that is refused is not told as a refused approval", (L1,), APPROVALS,
        "        return normalize_target(dict(row[\"target\"]))\n    except CanonicalizationError as exc:\n        raise ApprovalError(\n",
        "        return normalize_target(dict(row[\"target\"]))\n    except CanonicalizationError as exc:\n        raise AssertionError(\n"),
    one("R46-13", "a stored target that is refused breaks the dispatch", (L2, L3), APPROVED,
        "        target = None\n", "        raise AssertionError(\"broken\") from None\n"),
    one("R46-14", "one with its capability issued goes on without a target", (L3,), APPROVED,
        "                stages.RECEIVED, stages.DECIDED, stages.CAPABILITY_ISSUED):\n",
        "                stages.RECEIVED, stages.DECIDED):\n", allowed_errors=("AttributeError",)),
    one("R46-15", "one that is finished is refused instead of reported", (L3,), APPROVED,
        "        if row[\"pipeline_stage\"] in (\n                stages.RECEIVED, stages.DECIDED, stages.CAPABILITY_ISSUED):\n",
        "        if row[\"pipeline_stage\"] != stages.APPROVED:\n"),
    one("R46-16", "an approved one is refused and left open", (L2,), APPROVED,
        "                stages.RECEIVED, stages.DECIDED, stages.CAPABILITY_ISSUED):\n",
        "                stages.RECEIVED, stages.DECIDED, stages.CAPABILITY_ISSUED, stages.APPROVED):\n"),
    one("R46-17", "the history passes over a row that does not canonicalize", (L4,), HISTORY,
        "            if identity_keys(row[\"identity\"] or {}) & mine:\n",
        "            try:\n                theirs = identity_keys(row[\"identity\"] or {})\n            except CanonicalizationError:\n                continue\n            if theirs & mine:\n"),
    one("R46-18", "dnsx does not ask the canonicalizer", (A1,), DNSX,
        "        normalize_fqdn(name)\n", "        pass\n"),
    one("R46-19", "dnsx asks the canonicalizer and not its own checks of a label", (A2,), DNSX,
        "    if len(name) > 253 or len(labels) < 2 or not all(_LABEL.match(label) for label in labels):\n",
        "    if not all(_LABEL.match(label) for label in labels):\n"),
    one("R46-20", "an http adapter takes a host the canonicalizer refuses", (A3,), HTTP,
        "                    return target\n            except CanonicalizationError:\n                continue\n",
        "                    return target\n            except CanonicalizationError:\n                if normalize is normalize_fqdn:\n                    return target\n"),
    one("R46-21", "a page's spelling of an address is passed over", (W1,), WORKER,
        "                keys |= _spelled_address_keys(candidate)\n", ""),
    one("R46-22", "a url's host in a page is not looked at", (W1,), WORKER,
        "        host = urlsplit(token).hostname if \"://\" in token else token\n", "        host = token\n"),
    one("R46-23", "a page names the address and not its /32", (W1,), WORKER,
        "{(\"ip\", address), (\"cidr\", f\"{address}/32\")}", "{(\"ip\", address)}"),
    one("R46-24", "an observed spelling names the address too, and establishes it", (W3,), WORKER,
        "        {(\"raw\", norm)}\n        | _canonical_keys(value, _UNTYPED_IDENTITY_TYPES)\n",
        "        {(\"raw\", norm)}\n        | _spelled_address_keys(value)\n        | _canonical_keys(value, _UNTYPED_IDENTITY_TYPES)\n"),
    one("R46-25", "a leading zero is decimal", (F5, W1), TARGET,
        "            numbers.append(int(part, 8))\n", "            numbers.append(int(part))\n"),
    one("R46-26", "the text is not prepared: full-width digits are not digits", (F5, W1), TARGET,
        "nameprep(text.strip())", "text.strip()"),
    one("R46-27", "the ideographic full stop is not a dot", (F5, W1), TARGET,
        ".replace(\"\\u3002\", \".\")", ""),
    one("R46-28", "a part of more than 255 is let through", (F5,), TARGET,
        "    if any(number > 255 for number in head) or last >= 256 ** (4 - len(head)):\n",
        "    if last >= 256 ** (4 - len(head)):\n", allowed_errors=("AddressValueError",)),
    one("R46-29", "the text of the rule is changed", (D1, D2), WORKER,
        "address and not a pattern. url:", "address, not a number and not a pattern. url:"),
]


if __name__ == "__main__":
    main({entry.id: entry for entry in CATALOGUE})
