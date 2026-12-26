# ruff: noqa: E501  -- the edits quote source lines verbatim; they must match exactly
"""The mutations of D69-TOOLS T1 (plan items 269-270), as runnable checks (``mutation_check.py``).

``python scripts/mutations_tools1.py --list`` names them. The table that names them is the
pre-registered block of ``tests/test_tools1_dns_harness.py``.
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from mutation_check import Edit, Mutation, main  # noqa: E402

TABLE = "tests/test_tools1_dns_harness.py"
ALLOWLIST = "harness/action_allowlist.py"
OPTIONAL = "harness/optional_actions.py"
LOOP_ADAPTER = "harness/loop_adapter.py"
#: What the loop runs an action with moved here with D69-APPROVE (plan item 302): M7, M8, M13.
PARAMETERS = "control_plane/api/execution_parameters.py"
RUN_HARNESS = "scripts/run_harness.py"
RUN_SHADOW = "scripts/run_shadow.py"
READING = "scripts/shadow_lab/shadow_reading.py"
DNSX = "tool_gateway/adapters/dnsx.py"

S1 = "test_S1_the_sets_are_closed_and_every_default_is_off"
S2 = "test_S2_off_nothing_a_model_is_given_changes"
S4 = "test_S4_a_name_outside_the_optional_set_does_not_start"
S5 = "test_S5_values_that_do_not_hold_together_do_not_start"
S7 = "test_S7_the_header_the_banner_and_the_adapter_carry_what_is_turned_on"
T1 = "test_T1_the_action_is_offered_on_an_fqdn_scope_object_only"
T2 = "test_T2_a_task_for_an_ip_is_not_created_and_is_counted"
T3 = "test_T3_a_proposal_for_another_type_is_not_run_and_is_counted"
T4 = "test_T4_off_the_action_is_not_in_the_allowlist"
N2 = "test_N2_the_registered_server_and_network_are_the_ones_used"
I1 = "test_I1_dns_resolve_runs_dnsx_s_image"
I2 = "test_I2_a_scan_keeps_the_sandbox_it_was_given"
I4 = "test_I4_propose_action_is_handed_the_actions_own_sandbox"
V1 = "test_V1_the_view_has_a_limit_and_says_what_it_left_out"
V5 = "test_V5_values_over_the_per_field_limit_are_counted"
R2 = "test_R2_a_header_that_names_the_action_adds_it"
R3 = "test_R3_rule_11_4_follows_the_header"
E1 = "test_E1_dns_resolve_is_executed"
X1 = "test_X1_the_harness_runs_the_dnsx_image_against_the_lab"


def cells(*names: str) -> tuple[str, ...]:
    return tuple(f"{TABLE}::{name}" for name in names)


def one(id_: str, summary: str, run: tuple[str, ...], path: str, old: str, new: str,
        targets: tuple[str, ...] | None = None) -> Mutation:
    return Mutation(f"TOOLS1-{id_}", summary, cells(*run), edits=(Edit(path, old, new),),
                    targets=targets or run)


CATALOGUE = [
    one("M1", "with nothing turned on, the optional actions are offered", (S1, S2), ALLOWLIST,
        "    return (*ALLOWED_ACTIONS, *optional)\n",
        "    return (*ALLOWED_ACTIONS, *(optional or OPTIONAL_ACTIONS))\n"),
    one("M2", "the empty registration turns dns.resolve on", (S1,), RUN_SHADOW,
        "REGISTERED_OPTIONAL_ACTIONS: tuple[str, ...] = ",      # the mutant's value, whatever is registered
        'REGISTERED_OPTIONAL_ACTIONS: tuple[str, ...] = ("dns.resolve",) or '),
    one("M3", "a dns_server the proposal carries is used", (N2,), LOOP_ADAPTER,
        '        target = {**carried.target, "dns_server": self._optional.dns_server}\n',
        '        target = {"dns_server": self._optional.dns_server, **carried.target}\n'),
    one("M4", "dns.resolve without its values starts", (S5,), OPTIONAL,
        '        return ["dns.resolve needs both dns_server and dns_network_allowlist, and has no "\n'
        '                "default for either"]\n',
        "        return []\n",
        targets=(S5 + "[no_server]", S5 + "[no_allowlist]", S5 + "[neither]")),
    one("M5", "a nameserver outside the block starts", (S5,), OPTIONAL,
        '        return [f"dns_server {server!r} is outside dns_network_allowlist {allowlist[0]!r}"]\n',
        "        return []\n", targets=(S5 + "[outside]",)),
    one("M6", "a block of any size starts", (S5,), OPTIONAL,
        "    if str(block) != allowlist[0] or block.prefixlen != BLOCK_PREFIX:\n",
        "    if str(block) != allowlist[0]:\n",
        targets=(S5 + "[slash28]", S5 + "[slash30]")),
    one("M7", "the sandbox keeps nmap's image for every action", (I1, I4, X1), PARAMETERS,
        "    chosen.image = image\n", ""),
    one("M8", "every action is given dnsx's image", (I2,), PARAMETERS,
        '    image = getattr(registry.adapter_for(action), "IMAGE", None)\n',
        '    image = "cyberorch/dnsx:local"\n'),
    one("M9", "the view has no limit in all", (V1,), DNSX,
        "VIEW_MAX_CHARS = 16384\n", "VIEW_MAX_CHARS = 10 ** 9\n"),
    one("M10", "what the limits leave out is not counted", (V1, V5), DNSX,
        "    return _view(records, kept=kept, dropped=dropped, unparsable=unparsable)\n",
        "    return _view(records, kept=kept, dropped=0, unparsable=unparsable)\n"),
    one("M11", "the header says that nothing is turned on", (S7,), RUN_SHADOW,
        '    header: dict = {"optional_actions": list(optional.names)}\n',
        '    header: dict = {"optional_actions": []}\n', targets=(S7 + "[on]",)),
    # two edits since T2 (plan item 275): the scope object's type has a table of its own
    Mutation("TOOLS1-M12", "a target of any type passes",
             tuple(f"{TABLE}::{name}" for name in (T1, T2, T3)), targets=(T1, T2, T3), edits=(
                 Edit(ALLOWLIST, "    return action not in OPTIONAL_TARGET_TYPES or type_ in OPTIONAL_TARGET_TYPES[action]\n",
                      "    return True\n"),
                 Edit(ALLOWLIST, "    return action not in OPTIONAL_SCOPE_TYPES or type_ in OPTIONAL_SCOPE_TYPES[action]\n",
                      "    return True\n"))),
    one("M13", "the registered network is not passed on", (N2, E1), PARAMETERS,
        "        given[\"network_allowlist\"] = list(values.dns_network_allowlist)\n", "        pass\n"),
    one("M14", "the reading does not look at the header", (R2, R3), READING,
        '            optional = line.get("optional_actions", [])\n',
        "            optional = []\n"),
    one("M15", "run_harness does not ask whether the values hold together", (S4, S5), RUN_HARNESS,
        "    found = optional_action_problems(optional_actions)\n",
        "    found = []\n"),
    one("M16", "a counter made with nothing turned on carries dns.resolve", (T4,), ALLOWLIST,
        "    def __init__(self, *, optional: tuple[str, ...] = (), "
        "web_ports: tuple[int, ...] = ()) -> None:\n",
        "    def __init__(self, *, optional: tuple[str, ...] = OPTIONAL_ACTIONS, "
        "web_ports: tuple[int, ...] = ()) -> None:\n"),
]

if __name__ == "__main__":
    main({m.id: m for m in CATALOGUE})
