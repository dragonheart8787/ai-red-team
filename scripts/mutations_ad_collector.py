# ruff: noqa: E501  -- the edits quote source lines verbatim; they must match exactly
"""The mutations of ad.collect's domain (plan items 297, 298), as runnable checks
(``mutation_check.py``).

``python scripts/mutations_ad_collector.py --list`` names them. The table they are held against is
the pre-registered block of ``tests/test_ad_collector_targets.py``. Where a mutation refuses what a cell takes, the cell ends on
the refusal itself, which is the finding (``allowed_errors``).
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from mutation_check import Edit, Mutation, main  # noqa: E402

TABLE = "tests/test_ad_collector_targets.py"
TARGET = "control_plane/canonicalizer/target.py"
ADAPTER = "tool_gateway/adapters/ad_collector.py"
ALLOWLIST = "harness/action_allowlist.py"

A1 = "test_A1_a_value_read_as_an_address_is_refused"
A2 = "test_A2_a_value_that_ends_in_a_number_is_refused"
A3 = "test_A3_a_space_or_a_control_character_is_refused"
A4 = "test_A4_what_was_refused_is_refused_with_the_same_message"
A5 = "test_A5_every_other_value_is_passed_on_verbatim"
A6 = "test_A6_nothing_else_changes"
R1 = "test_R1_the_adapter_and_the_canonicalizer_have_one_rule"
R2 = "test_R2_they_agree_on_every_name"
I1 = "test_I1_the_identity_is_opaque_as_before"
N1 = "test_N1_dns_server_is_checked_as_before"
E1 = "test_E1_the_dispatch_refuses_it_before_anything_runs"
E2 = "test_E2_a_domain_reaches_the_sandbox"
M1 = "test_M1_no_action_a_model_is_offered_takes_one"

ASK = "    if may_be_read_as_address(target):\n"
SPACE = "    if any(char.isspace() or unicodedata.category(char) == \"Cc\" for char in target):\n"
FIRST = "    if not _DOMAIN_LABEL.match(target.split(\".\", 1)[0]):\n"
NAME = "    name = \".\".join(_prepared(label) for label in _DOTS.split(text.strip())).rstrip(\".\")\n"


def one(ident, summary, targets, path, old, new, **extra):
    return Mutation(ident, summary, (TABLE,), edits=(Edit(path, old, new),), targets=targets,
                    **extra)


CATALOGUE = [
    one("AD-1", "the adapter does not ask about addresses", (A1, A2, A6, R1, E1), ADAPTER,
        ASK, "    if False:\n"),
    one("AD-2", "it asks about the first label", (A2, A5, A6, R1, E1), ADAPTER,
        ASK, "    if may_be_read_as_address(target.split(\".\", 1)[0]):\n",
        allowed_errors=("AdapterError",)),
    one("AD-3", "it asks about values with a dot only", (A1, A2, A6), ADAPTER,
        ASK, "    if \".\" in target and may_be_read_as_address(target):\n"),
    one("AD-4", "it asks for a whole fqdn", (A5, A6), ADAPTER, ASK,
        "    from control_plane.canonicalizer.target import CanonicalizationError, normalize_fqdn\n"
        "    try:\n        normalize_fqdn(target)\n        refused = False\n"
        "    except CanonicalizationError:\n        refused = True\n    if refused:\n",
        allowed_errors=("AdapterError",)),
    one("AD-5", "a space is not looked for", (A3, A6, E1), ADAPTER,
        SPACE, "    if any(unicodedata.category(char) == \"Cc\" for char in target):\n"),
    one("AD-6", "a control character is not looked for", (A3,), ADAPTER,
        SPACE, "    if any(char.isspace() for char in target):\n"),
    one("AD-7", "a space is looked for at the ends only", (A3, A6, E1), ADAPTER,
        SPACE, "    if target != target.strip():\n"),
    one("AD-8", "the first label's check is gone", (A4, A6), ADAPTER, FIRST, "    if False:\n"),
    one("AD-9", "the value is made a name on its way", (A5, E2), ADAPTER,
        ASK, "    target = target.lower().rstrip(\".\")\n" + ASK),
    one("AD-10", "dns_server's check is loosened", (N1,), ADAPTER,
        "            ipaddress.ip_address(dns_server)\n",
        "            ipaddress.ip_address(dns_server.strip())\n"),
    one("AD-11", "dots at the end hide the number", (A1, A2, A6, R2), TARGET,
        NAME, NAME.replace(".rstrip(\".\")", "")),
    one("AD-12", "the text is not prepared", (A1, A2, A6, R2), TARGET,
        "        return nameprep(label)\n", "        return label\n"),
    one("AD-13", "only the full stop is a dot", (A2,), TARGET,
        "re.compile(\"[.\\u3002\\uff0e\\uff61]\")", "re.compile(\"[.]\")"),
    one("AD-14", "a label the preparation refuses is a number", (A5,), TARGET,
        "    except UnicodeError:\n        return label\n",
        "    except UnicodeError:\n        return \"0\"\n", allowed_errors=("AdapterError",)),
    one("AD-15", "a label the preparation refuses breaks the check", (A2, A5), TARGET,
        "    except UnicodeError:\n        return label\n",
        "    except UnicodeError:\n        raise\n", allowed_errors=("UnicodeError",)),
    one("AD-16", "the canonicalizer has a rule of its own", (R1,), TARGET,
        "    if _reads_as_address(name):\n",
        "    if _is_address(name) or re.fullmatch(\"[0-9]+|0x[0-9a-f]*\", out[-1]):\n",
        allowed_errors=("CanonicalizationError",)),
    one("AD-17", "the identity is held to it too", (I1,), TARGET,
        "        value = ivalue.strip()\n",
        "        value = ivalue.strip()\n        value = \"\" if may_be_read_as_address(value) else value\n"),
    one("AD-18", "ad.collect is one of a run's optional actions", (M1,), ALLOWLIST,
        "def offered_actions(", "OPTIONAL_ACTIONS = (*OPTIONAL_ACTIONS, \"ad.collect\")\n\n\ndef offered_actions("),
]


if __name__ == "__main__":
    main({entry.id: entry for entry in CATALOGUE})
