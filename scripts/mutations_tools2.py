# ruff: noqa: E501  -- the edits quote source lines verbatim; they must match exactly
"""The mutations of D69-TOOLS T2 (plan items 274-275), as runnable checks (``mutation_check.py``).

``python scripts/mutations_tools2.py --list`` names them. The table they are held against is the
pre-registered block of ``tests/test_tools2_web_harness.py``.
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from mutation_check import Edit, Mutation, main  # noqa: E402

TABLE = "tests/test_tools2_web_harness.py"
ALLOWLIST = "harness/action_allowlist.py"
OPTIONAL = "harness/optional_actions.py"
ADAPTER = "harness/loop_adapter.py"
LEDGER = "harness/task_ledger.py"
WORKER = "agents/llm/worker_base.py"
SUPERVISOR = "agents/llm/supervisor_base.py"
API = "control_plane/api/function_api.py"
DISPATCH = "control_plane/orchestrator/dispatch.py"
PROXY = "control_plane/orchestrator/run_proxy.py"
SANDBOX = "tool_gateway/sandbox.py"
SHADOW = "scripts/run_shadow.py"
READING = "scripts/shadow_lab/shadow_reading.py"

S1 = "test_S1_the_sets_are_closed_and_every_default_is_off"
S2 = "test_S2_without_web_get_nothing_a_model_is_given_changes"
S4 = "test_S4_values_that_do_not_hold_together_do_not_start"
S6 = "test_S6_the_header_the_banner_and_the_adapter_carry_what_is_turned_on"
S8 = "test_S8_the_reading_adds_web_get_only_with_its_values"
T1 = "test_T1_the_action_is_offered_on_a_cidr_scope_object_only"
T2 = "test_T2_a_target_that_is_not_an_ip_is_refused_and_counted"
Q1 = "test_Q1_a_reply_with_another_port_is_refused"
Q2 = "test_Q2_a_reply_with_a_path_outside_the_rule_is_refused"
Q3 = "test_Q3_a_proposal_past_the_worker_is_held_to_the_same"
P1 = "test_P1_one_proxy_granted_exactly_the_request_after_the_run_row"
P5 = "test_P5_a_plan_that_is_not_the_recorded_one_is_not_run"
C1 = "test_C1_a_proxy_that_does_not_start_is_a_run_that_did_not"
C2 = "test_C2_however_the_tool_ends_the_proxy_goes"
C3 = "test_C3_what_was_not_removed_is_audited_and_the_result_kept"
C4 = "test_C4_a_clean_run_leaves_nothing_and_the_target_side_alone"
C5 = "test_C5_a_removal_nobody_saw_is_not_reported_as_done"
N1 = "test_N1_a_target_network_the_scope_does_not_give_is_refused"
N2 = "test_N2_a_run_proxy_stands_alone"
D1 = "test_D1_an_approved_web_get_says_why_it_did_not_run"
L1 = "test_L1_why_an_allowed_task_was_not_executed"
L2 = "test_L2_a_web_get_has_its_port_and_a_name_for_its_path"
L3 = "test_L3_the_path_is_inside_the_block_only"
L6 = "test_L6_the_network_reasons_are_the_schedulers"
O2 = "test_O2_off_a_web_get_does_not_reach_the_pipeline"
X1 = "test_X1_the_harness_asks_the_target_once_through_a_proxy_of_the_runs_own"
X2 = "test_X2_a_proxy_is_found_by_its_run_and_only_its_own"


def one(id_: str, summary: str, run: tuple[str, ...], path: str, old: str, new: str,
        targets: tuple[str, ...] | None = None, also: tuple[Edit, ...] = ()) -> Mutation:
    return Mutation(f"TOOLS2-{id_}", summary, tuple(f"{TABLE}::{name}" for name in run),
                    edits=(Edit(path, old, new), *also), targets=targets or run)


CATALOGUE = [
    one("M1", "the registration's constant is web.get from the start", (S1,), SHADOW,
        "REGISTERED_OPTIONAL_ACTIONS: tuple[str, ...] = ",      # the mutant's value, whatever is registered
        'REGISTERED_OPTIONAL_ACTIONS: tuple[str, ...] = ("web.get",) or '),
    one("M2", "the schema has port and path whatever the actions", (S2,), WORKER,
        "    if WEB_GET in actions:\n", "    if True:\n"),
    one("M3", "443 is a port a run may register", (S4,), OPTIONAL,
        " or port == TLS_PORT\n", "\n", targets=(S4 + "[tls]",)),
    one("M4", "networks that overlap are not a problem", (S4,), OPTIONAL,
        "    return found or _overlaps(optional)\n", "    return found\n",
        targets=(S4 + "[overlap]", S4 + "[overlap_dns]")),
    one("M5", "the header names web.get without its values", (S6,), SHADOW,
        "    if optional.web_get:\n", "    if False:\n", targets=(S6 + "[on]",)),
    one("M6", "the reading takes web.get without its values", (S8,), READING,
        '            if "web.get" in optional and not line.get("web_get"):\n', "            if False:\n"),
    one("M7", "web.get is offered on a scope object of any type", (T1,), ALLOWLIST,
        "    return action not in OPTIONAL_SCOPE_TYPES or type_ in OPTIONAL_SCOPE_TYPES[action]\n",
        "    return True\n"),
    # the one definition is worker_base's since plan item 287
    one("M8", "web.get takes an fqdn", (S1, T2), WORKER,
        '    {"dns.resolve": ("fqdn",), WEB_GET: ("ip",), HTTP_FINGERPRINT: ("ip",)})\n',
        '    {"dns.resolve": ("fqdn",), WEB_GET: ("ip", "fqdn"), HTTP_FINGERPRINT: ("ip",)})\n',
        targets=(S1, T2 + "[fqdn]")),
    one("M9", "the Worker's reply may name any port", (Q1,), WORKER,
        "            if type(port) is not int or port not in selected.web_ports:\n",
        "            if type(port) is not int:\n", targets=(Q1 + "[not_listed]",)),
    one("M10", "a port that only equals a listed one is taken", (Q1,), WORKER,
        "            if type(port) is not int or port not in selected.web_ports:\n",
        "            if port not in selected.web_ports:\n", targets=(Q1 + "[float]",)),
    one("M11", "the harness does not check the port", (Q3,), ALLOWLIST,
        "    if type(port) is not int or counter is None or port not in counter.web_ports:\n",
        "    if False:\n", targets=(Q3 + "[port-not_listed]", Q3 + "[port-absent]")),
    one("M12", "the harness does not check the path", (Q3,), ALLOWLIST,
        '    if not web_path_accepted(asked.get("path")):\n', "    if False:\n",
        targets=(Q3 + "[path-query]", Q3 + "[path-absent]")),
    one("M13", "a path may have any character", (Q2,), WORKER,
        "_WEB_PATH.fullmatch(path) is not None", 'path.startswith("/")',
        targets=(Q2 + "[query]", Q2 + "[glob]", Q2 + "[space]")),
    one("M14", "a path has no limit", (Q2,), WORKER,
        "len(path) <= WEB_PATH_MAX_CHARS", "True", targets=(Q2 + "[long]",)),
    one("M15", "a path need not be in its canonical form", (Q2,), WORKER,
        " and normalize_path(path) == path)\n", ")\n",
        targets=(Q2 + "[dots]", Q2 + "[authority]"),
        # since plan item 287 the pattern says the form too: both have to go for the same meaning
        also=(Edit(WORKER, 'WEB_PATH_PATTERN = f"^/({_SEGMENT}(/{_SEGMENT})*/?)?$"\n',
                   'WEB_PATH_PATTERN = "^/[A-Za-z0-9._~/-]*$"\n'),)),
    one("M16", "the proxy is granted two requests", (P1, X1), PROXY,
        '                       "max_requests": grant.max_requests},\n',
        '                       "max_requests": 2},\n'),
    one("M17", "the proxy is granted port 80", (P1,), PROXY,
        '                       "port": grant.port, "methods": sorted(grant.methods),\n                       "max_requests"',
        '                       "port": 80, "methods": sorted(grant.methods),\n                       "max_requests"'),
    one("M18", "the proxy carries no run id", (P1, X1), PROXY,
        "                run_id=run_id, engagement_id=engagement_id)\n            real",
        "                run_id=None, engagement_id=engagement_id)\n            real"),
    one("M19", "the proxy is not removed after the run", (C2, C4), PROXY,
        "    finally:\n        _clean_up(", "    finally:\n        _ = lambda: _clean_up("),
    one("M20", "the clean-up is skipped when the run ends in an exception", (C1, C2), PROXY,
        "        yield real\n    finally:\n", "        yield real\n    except GeneratorExit:\n        raise\n    else:\n",
        targets=(C1 + "[range]", C2 + "[unknown]", C2 + "[interrupted]")),
    one("M21", "the tool-side network is left", (C4, X1), PROXY,
        "        sandbox.remove_network([networks.tool_network])\n", ""),
    one("M22", "a proxy that does not start is an unknown outcome", (C1,), PROXY,
        "            raise NotStarted(f\"the run's egress proxy did not start: {exc}\") from exc\n",
        "            raise\n", targets=(C1 + "[unknown]",)),
    one("M23", "the plan with the proxy is not compared with the recorded one", (P5,), PROXY,
        "            if not _same_but_for_the_proxy(plan, real, endpoint.url):\n", "            if False:\n"),
    one("M24", "only the command is compared", (P5,), PROXY,
        "    return replace(real, command=first.command, proxy_url=first.proxy_url) == first \\\n        and command == list(first.command)\n",
        "    return command == list(first.command)\n", targets=(P5 + "[url]", P5 + "[limit]")),
    one("M25", "what was not removed is not audited", (C3,), PROXY,
        "    if not left:\n        return\n", "    return\n"),
    one("M26", "a removal that failed is believed", (C5,), SANDBOX,
        "            return not containers.list(all=True, filters=labels, ignore_removed=True)\n",
        "            return True\n", targets=(C5 + "[refuses]",)),
    one("M27", "every proxy is removed, whoever's run it is", (X2,), SANDBOX,
        '        labels = {"label": ["cyberorch.egress_proxy", f"cyberorch.run_id={run_id}"]}\n',
        '        labels = {"label": ["cyberorch.egress_proxy"]}\n'),
    one("M28", "the target network is not checked", (N1,), API,
        "        refusal = _target_network_refusal(run.egress_proxy.target_network, scope, identity)\n",
        "        refusal = None\n"),
    one("M29", "the reserved addresses of the part are not looked at", (N1,), API,
        '            or derive_block(scope_type="cidr", scope_value=network, **target).skip)\n',
        "            or None)\n", targets=(N1 + "[reserved_in_the_part]",)),
    one("M30", "the tool joins the target's network too", (P1,), API,
        "        return [run.egress_proxy.tool_network], refusal\n",
        "        return [run.egress_proxy.tool_network, run.egress_proxy.target_network], refusal\n"),
    one("M31", "a proxy_url beside egress_proxy is taken", (N2,), API,
        "        if proxy_url is not None or network_allowlist is not None:\n", "        if False:\n"),
    one("M32", "a web request with no proxy is run", (D1,), DISPATCH,
        "    if registry.requires_proxy(capability.action) and not proxy_url and run_proxy is None:\n",
        "    if False:\n"),
    one("M33", "the ledger's reason is always other", (L1,), LEDGER,
        "{code if code in NOT_EXECUTED_REASONS else OTHER}", "{OTHER}",
        targets=(L1 + "[range]", L1 + "[reserved]", L1 + "[plan]")),
    one("M34", "the ledger's reason is not held to the closed set", (L1,), LEDGER,
        "{code if code in NOT_EXECUTED_REASONS else OTHER}", "{code}", targets=(L1 + "[text]",)),
    one("M35", "every path has the same name", (L2, L3), LEDGER,
        'refs.setdefault(path, f"p{len(refs) + 1}")', 'refs.setdefault(path, "p1")'),
    one("M36", "the path itself is in the trusted half", (L2, L3), LEDGER,
        'refs.setdefault(path, f"p{len(refs) + 1}")', "refs.setdefault(path, path)"),
    one("M37", "the paths are shown nowhere", (L3,), SUPERVISOR,
        "                 if state.request_paths else {}),\n", "                 if False else {}),\n"),
    one("M38", "a web.get is proposed when it is off", (O2,), ADAPTER,
        "        if not self._optional.web_get:\n", "        if False:\n"),
    one("M39", "a reason the scheduler has is missing in the ledger's copy", (L6,), LEDGER,
        '    "authorized_scope_missing",\n', ""),
]

if __name__ == "__main__":
    main({m.id: m for m in CATALOGUE})
