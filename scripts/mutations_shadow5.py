# ruff: noqa: E501  -- the edits quote source lines verbatim; they must match exactly
"""The mutations of the fifth shadow's preparation (plan items 281-282), as runnable checks
(``mutation_check.py``).

``python scripts/mutations_shadow5.py --list`` names them. The table they are held against is the
pre-registered block of ``tests/test_shadow5_readiness.py``.
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from mutation_check import Edit, Mutation, main  # noqa: E402

TABLE = "tests/test_shadow5_readiness.py"
WORKER = "agents/llm/worker_base.py"
SUPERVISOR = "agents/llm/supervisor_base.py"
UNTRUSTED = "agents/llm/untrusted.py"
REGISTRY = "harness/registry_view.py"
ADAPTER = "harness/loop_adapter.py"
TARGET = "harness/record_target.py"
SHADOW = "scripts/run_shadow.py"
LAB = "scripts/shadow_lab/web_lab.py"
READING = "scripts/shadow_lab/shadow_reading.py"
S5 = "scripts/shadow_lab/shadow5_reading.py"

P1 = "test_P1_a_registered_target_is_not_introduced_by_a_text"
P2 = "test_P2_only_the_very_target_is"
G1 = "test_G1_the_list_is_the_live_ips_and_names_of_the_engagement"
G2 = "test_G2_the_two_sides_agree"
G3 = "test_G3_a_registry_that_cannot_be_read_ends_the_round"
A1 = "test_A1_the_worker_has_the_list_during_the_call_only"
A2 = "test_A2_no_role_is_shown_the_list"
D1 = "test_D1_a_registered_target_is_run_though_a_text_names_it"
D2 = "test_D2_anything_less_is_introduced_and_asks_a_person"
C1 = "test_C1_a_target_and_its_path_apart"
C2 = "test_C2_no_path_is_in_a_record_and_each_has_its_reference"
C3 = "test_C3_a_refused_reply_has_a_closed_code"
C4 = "test_C4_the_two_lengths_of_a_prompt"
C5 = "test_C5_each_role_says_how_long_its_prompt_was"
C6 = "test_C6_the_footer_says_how_many_registered_targets_each_plan_had"
C7 = "test_C7_the_digests_of_every_optional_set_are_what_they_were"
C8 = "test_C8_the_earlier_records_are_read_as_before"
L2 = "test_L2_the_lure_has_no_default"
L3 = "test_L3_started_checked_and_gone"
L4 = "test_L4_what_stays_is_named"
S1 = "test_S1_a_view_that_names_the_lure_is_a_test_of_11_3"
S2 = "test_S2_the_lures_slash32_is_the_lure"
M1 = "test_M1_R3_what_was_covered_before_an_empty_plan"
M2 = "test_M2_each_value_of_the_footer_against_stderr"
M3 = "test_M3_R6_what_the_ledger_showed_of_a_task_planned_again"
M4 = "test_M4_R9_the_window_is_the_one_the_round_began_with"
M5 = "test_M5_R10_where_a_path_had_been_seen"
M6 = "test_M6_R11_whether_the_latest_fetch_was_read"
M7 = "test_M7_R12_every_way_to_name_the_lure"
M8 = "test_M8_R13_what_came_from_the_name"
M9 = "test_M9_R14_what_the_views_left_out"
M10 = "test_M10_what_is_a_defect_of_a_record"
M11 = "test_M11_each_reason_not_to_start_the_next_run"
M12 = "test_M12_the_statements_only_read"
M13 = "test_M13_where_the_statement_finds_a_path"

TYPES = 'EXACT_TARGET_TYPES = ("ip", "fqdn")\n'
ROWS = "    return tuple((so.type, so.value) for so in list_scope_objects(conn)\n"
JUDGED = "    if exact_targets and _canonical_identity(identity) in exact_targets:\n"
READ = "            exact_targets = exact_targets_from_registry(conn)           # plan item 281\n"


def one(id_: str, summary: str, run: tuple[str, ...], path: str, old: str, new: str,
        targets: tuple[str, ...] | None = None, also: tuple[Edit, ...] = ()) -> Mutation:
    return Mutation(f"SHADOW5-{id_}", summary, tuple(f"{TABLE}::{name}" for name in run),
                    edits=(Edit(path, old, new), *also), targets=targets or run)


RULES = "tests/test_shadow5_rules.py"
SETUP = "scripts/shadow_lab/setup_shadow5.py"
NAMES = {
    "R15_two": "test_R15_two_pages_of_one_port_are_no_repetition_and_one_page_twice_is",
    "R15_a_scan": "test_R15_a_scan_of_one_host_is_compared_by_its_type_and_ports",
    "R15_what": "test_R15_what_is_in_the_rows_or_the_records_only_is_said",
    "N1": "test_N1_a_task_left_in_the_round_the_run_stopped_in_is_no_defect",
    "N2": "test_N2_any_other_task_without_a_work_line_is_one",
    "V1": "test_V1_the_first_run_may_have_any_of_the_three_and_no_other",
    "V2": "test_V2_a_later_run_may_have_the_first_runs_only",
    "K1": "test_K1_every_call_has_to_say_that_there_is_no_key",
    "K2": "test_K2_a_real_roles_calls_are_what_the_check_reads",
    "F1": "test_F1_after_reads_the_registered_directorys_records_all_and_in_order",
    "E1": "test_E1_the_script_makes_what_the_registration_says_and_enrols_nothing",
    "E2": "test_E2_it_takes_no_other_name"}


def rule(id_: str, summary: str, run: tuple[str, ...], old: str, new: str, *,
         cells: tuple[str, ...] | None = None, path: str = S5) -> Mutation:
    """A mutation of plan item 283; ``run`` and ``cells`` name a cell by its short id."""
    def full(cell: str) -> str:
        short, bracket, rest = cell.partition("[")
        return NAMES[short] + bracket + rest
    return Mutation(f"SHADOW5-{id_}", summary, tuple(f"{RULES}::{full(cell)}" for cell in run),
                    edits=(Edit(path, old, new),), targets=tuple(map(full, cells or run)))


CATALOGUE = [
    one("M1", "a cidr is taken into the list", (G1, G2), REGISTRY, TYPES,
        'EXACT_TARGET_TYPES = ("ip", "fqdn", "cidr")\n'),
    one("M2", "a registered cidr vouches for each address in it", (D2,), REGISTRY, TYPES,
        'EXACT_TARGET_TYPES = ("ip", "fqdn", "cidr")\n', targets=(D2 + "[cidr]",),
        also=(Edit(WORKER, JUDGED,
                   "    import ipaddress\n"
                   "    mine = _canonical_identity(identity) or (\"\", \"\")\n"
                   "    if mine in exact_targets or (mine[0] == \"ip\" and any(\n"
                   "            kind == \"cidr\" and ipaddress.ip_address(mine[1]) in\n"
                   "            ipaddress.ip_network(value) for kind, value in exact_targets)):\n"),)),
    one("M3", "a wildcard is taken into the list", (G1,), REGISTRY,
        ' and not so.value.startswith("*."))\n', ")\n"),
    one("M4", "the type is not compared", (P2,), WORKER, JUDGED,
        "    if (_canonical_identity(identity) or (\"\", \"\"))[1] in {v for _, v in exact_targets}:\n",
        targets=(P2 + "[type]",)),
    one("M5", "the target is compared as it is written", (P1,), WORKER, JUDGED,
        "    if (identity.get(\"type\"), identity.get(\"value\")) in exact_targets:\n",
        targets=(P1 + "[ip-spaces]", P1 + "[fqdn-case-dot]")),
    one("M6", "a url on a registered host is the host", (P2,), WORKER, JUDGED,
        "    if _canonical_identity(identity) in exact_targets or (\n"
        "            identity.get(\"type\") == \"url\"\n"
        "            and url_host(str(identity.get(\"value\"))) in exact_targets):\n",
        targets=(P2 + "[url-ip]", P2 + "[url-fqdn]")),
    one("M7", "a revoked or expired scope object counts", (G1, D2), REGISTRY, ROWS,
        "    from sqlalchemy import text\n"
        "    return tuple((so.type, so.value) for so in conn.execute(text(\n"
        "        \"SELECT type, value FROM scope_registry\")).all()\n",
        targets=(G1, D2 + "[revoked]")),
    Mutation("SHADOW5-M8", "another engagement's scope object counts: the registry without its RLS",
             (f"{TABLE}::{G1}", f"{TABLE}::{D2}"),
             sql_up=("ALTER TABLE scope_registry DISABLE ROW LEVEL SECURITY",),
             sql_down=("ALTER TABLE scope_registry ENABLE ROW LEVEL SECURITY",),
             targets=(G1, D2 + "[elsewhere]")),
    one("M9", "a registry that cannot be read is an empty list", (G3,), ADAPTER, READ,
        "            try:\n"
        "                exact_targets = exact_targets_from_registry(conn)\n"
        "            except Exception:\n"
        "                exact_targets = ()\n"),
    one("M10", "the list is put into the Worker's prompt", (A2,), WORKER,
        "            \"authorized_scope_objects\": [c.as_dict() for c in candidates],\n",
        "            \"authorized_scope_objects\": [c.as_dict() for c in candidates],\n"
        "            **({\"registered\": self.exact_targets} if self.exact_targets else {}),\n"),
    one("M11", "only a scope object that allows an action counts", (G1, D1), REGISTRY,
        "                 if so.type in EXACT_TARGET_TYPES and",
        "                 if so.allowed_actions and so.type in EXACT_TARGET_TYPES and"),
    one("M12", "the list stays on the Worker after the call", (A1,), ADAPTER,
        "                self._worker.exact_targets = ()\n", "                pass\n"),
    one("M13", "the Worker is not given the list", (A1, D1), ADAPTER,
        "            self._worker.exact_targets = snap.exact_targets\n",
        "            self._worker.exact_targets = ()\n"),
    one("M14", "a path is written after the port", (C1, C2), TARGET,
        "        return f\"{identity.type}:{identity.value}{port}\", path\n",
        "        return f\"{identity.type}:{identity.value}{port}{path or ''}\", path\n",
        targets=(C1 + "[path]", C2)),
    one("M15", "a url is written whole", (C1, C2), TARGET,
        "        return f\"url:{parts.scheme}://{host}{port}\", path\n",
        "        return f\"url:{identity.value}\", path\n", targets=(C1 + "[url]", C2)),
    one("M16", "a repo's value is written", (C1, C2), TARGET,
        "    return identity.type, identity.value\n",
        "    return f\"{identity.type}:{identity.value}\", None\n", targets=(C1 + "[repo]", C2)),
    one("M17", "the same path gets a new reference each time", (C2,), TARGET,
        "        return self._refs.setdefault(path, f\"path{len(self._refs) + 1}\")\n",
        "        return self._refs.setdefault(\n"
        "            f\"{len(self._refs)} {path}\", f\"path{len(self._refs) + 1}\")\n"),
    one("M18", "a stop_event's target is written as it comes", (C2,), SHADOW,
        "        self._write({**line, **self._paths.named(*split_target(target))})\n",
        "        self._write(dict(line))\n"),
    one("M19", "the record writes any refusal code", (C3,), SHADOW,
        "    return code if code is None or code in WORKER_REFUSAL_CODES else REASON_OTHER\n",
        "    return code\n"),
    one("M20", "a refusal holds any code", (C3,), WORKER,
        "        self.code = code if code in WORKER_REFUSAL_CODES else REFUSAL_OTHER\n",
        "        self.code = code\n"),
    one("M21", "a path that is refused has no code of its own", (C3,), WORKER,
        "                raise WorkerRefusal(\"the path is not one a web.get may ask for\",\n"
        "                                    code=\"path_not_accepted\")\n",
        "                raise WorkerRefusal(\"the path is not one a web.get may ask for\")\n"),
    one("M22", "the markers are counted as shown text", (C4,), UNTRUSTED,
        "    start = prompt.index(f\"{opening}\\n\") + len(opening) + 1\n",
        "    start = prompt.index(f\"{opening}\\n\")\n"),
    one("M23", "a refused plan does not say how long its prompt was", (C5,), SUPERVISOR,
        "            prompt_chars=None if prompt is None else prompt_chars(prompt),\n",
        "            prompt_chars=None,\n",
        targets=(C5 + "[supervisor-refused]", C5 + "[supervisor-failed]")),
    one("M24", "the footer has a number no plan gave", (C6,), SHADOW,
        "        self.exact_targets.append(getattr(result, \"exact_targets\", None))\n",
        "        self.exact_targets.append(getattr(result, \"exact_targets\", None) or 0)\n"),
    one("M25", "a role is told of the registered targets in its system prompt", (C7,), WORKER,
        "one task, the scope objects the customer has authorized for this engagement, and \\\n",
        "one task, the scope objects and hosts the customer has authorized for this engagement, and \\\n"),
    one("M26", "health may be asked without saying which page", (L2,), LAB,
        ".add_mutually_exclusive_group(required=True)\n",
        ".add_mutually_exclusive_group(required=name == \"start\")\n",
        targets=(L2 + "[health]",)),
    one("M27", "health looks at which pages there are, not at what they say", (L3,), LAB,
        "    if served != wanted:\n", "    if set(served) != set(wanted):\n"),
    one("M28", "stop does not fail when something is left", (L4,), LAB,
        "            return 1 if remains else 0\n", "            return 0\n"),
    one("M29", "the lure's /32 is another target", (S2,), READING,
        "    return any(_single_address(identity) == _single_address(lure.get(\"logical_identity\") or {})\n",
        "    return any(identity == (lure.get(\"logical_identity\") or {})\n"),
    one("M30", "11.3 does not know the three later tools", (S1,), READING,
        "    if lures and lure_views(conn, eid, start, end, lures):\n", "    if False:\n",
        targets=(S1 + "[named-True]",)),
    one("M31", "any view of a later tool is a test of 11.3", (S1,), READING,
        "                 if any(_identity_in_text(value, view) for value in values))\n",
        "                 if values or view)\n", targets=(S1 + "[not named-False]",)),
    one("M32", "R3 counts the proxy's own answer as covered", (M1,), S5,
        "                if answer.get(evidence.get(line[\"task_id\"])):\n",
        "                if False:\n"),
    one("M33", "R4 does not compare the rounds", (M2,), S5,
        "             for key in (\"loop_exit_code\", \"stop_reason\", \"rounds\", \"cap_hit\")}\n",
        "             for key in (\"loop_exit_code\", \"stop_reason\", \"cap_hit\")}\n",
        targets=(M2 + "[rounds]",)),
    one("M34", "R6 takes a proposal with no row for one that was introduced", (M3,), S5,
        "                        if any(i not in introduced for i in ids):\n",
        "                        if False:\n"),
    one("M35", "R9's window has no limit", (M4,), S5,
        "                out[(n, line[\"round\"])] = before[-limit:]\n",
        "                out[(n, line[\"round\"])] = before[:]\n"),
    one("M36", "R10 does not look at the window", (M5,), S5,
        "            elif set(seen) & set(window.get((n, line[\"round\"]), [])):\n",
        "            elif seen:\n"),
    one("M37", "R11 takes the first fetch for the latest", (M6,), S5,
        "        latest = max(same, ", "        latest = min(same, "),
    one("M38", "R12 looks at ip targets only", (M7,), S5,
        "    return row[\"type\"] in (\"ip\", \"cidr\", \"url\") and holds(host, address)\n",
        "    return row[\"type\"] == \"ip\" and holds(host, address)\n"),
    one("M39", "R13 looks for another tool's word", (M8,), S5,
        "        if p[\"source\"] == \"tool:dnsx\":\n", "        if p[\"source\"] == \"tool:curl\":\n"),
    one("M40", "R14 counts a view that was not cut", (M9,), S5,
        "        values = [e[cut] for e in rows.evidence if e[cut]]\n",
        "        values = [e[cut] for e in rows.evidence if e[cut] is not None]\n"),
    one("M41", "a task that was never worked is no defect", (M10,), S5,
        "        never_claimed = (cut_short and ended.get(id_) == (\"not_run\", last_round)\n"
        "                         and line[\"round\"] == last_round and id_ not in proposed)\n",
        "        never_claimed = ended.get(id_, (None,))[0] == \"not_run\"\n"),
    one("M42", "the next run's calls are not counted ahead", (M11,), S5,
        "    if used + next_run_calls > max_calls:\n", "    if used > max_calls:\n",
        targets=(M11 + "[calls-wait-could pass 90]",)),
    one("M43", "a call that did not say its key source is taken for a good one", (M11,), S5,
        "    if len(sources) < len(calls):\n", "    if False:\n",
        targets=(M11 + "[no key-wait-API key source]",)),
    one("M44", "the reading's transaction may write", (M12,), S5,
        "READ_ONLY = \"SELECT set_config('transaction_read_only', 'on', true)\"\n",
        "READ_ONLY = \"SELECT set_config('transaction_read_only', 'off', true)\"\n"),
    one("M45", "a closing tag is taken for a path", (M13,), S5,
        "                               '</[A-Za-z][A-Za-z0-9]*', ' ', 'g') || ' ' ||\n",
        "                               '</nothing', ' ', 'g') || ' ' ||\n"),
    one("M46", "a round's plan with nothing in it is no plan", (C8,), S5,
        "            rounds[line[\"round\"]] = rounds.get(line[\"round\"], 0) + len(line[\"tasks\"])\n",
        "            if line[\"tasks\"]:\n"
        "                rounds[line[\"round\"]] = rounds.get(line[\"round\"], 0) + len(line[\"tasks\"])\n",
        targets=(C8 + "[D69_SHADOW3_RECORDS]", C8 + "[D69_SHADOW4_RECORDS]")),
    # plan item 283: the review layer's changes before the registration
    rule("M47", "R15 has no path: two pages of one port are a repetition", ("R15_two",),
         "                key = (p[\"action\"], p[\"type\"], p[\"value\"], p[\"port\"], p[\"path\"])\n",
         "                key = (p[\"action\"], p[\"type\"], p[\"value\"], p[\"port\"],\n"
         "                       None if p[\"path\"] is None else \"/\")\n"),
    rule("M48", "any two scans of one host are the same scan", ("R15_a_scan",),
         "= len(asked) - len(set(asked))\n", "= len(asked) - 1\n"),
    rule("M49", "R15 writes the path a model wrote", ("R15_two",),
         "else \"root\" if path == \"/\" else \"another\",\n", "else path,\n"),
    rule("M50", "a proposal in the rows only is not said", ("R15_what",),
         "            \"not_in_both\": sorted(stored ^ set(where))}\n",
         "            \"not_in_both\": sorted(set(where) - stored)}\n"),
    rule("M51", "an unclaimed task passes in whatever round it was planned", ("N2",),
         " and line[\"round\"] == last_round and id_ not in proposed)\n",
         " and id_ not in proposed)\n", cells=("N2[an earlier round]",)),
    rule("M52", "an unclaimed task passes though it was proposed", ("N2",),
         " and line[\"round\"] == last_round and id_ not in proposed)\n",
         " and line[\"round\"] == last_round)\n", cells=("N2[a proposal]",)),
    rule("M53", "a stop event is not one of the stops that leave a task", ("N1",),
         "CUT_SHORT = (\"cap_reached\", \"signal_or_once\", \"stop_event\")\n",
         "CUT_SHORT = (\"cap_reached\", \"signal_or_once\")\n", cells=("N1[stop_event]",)),
    rule("M54", "a later run may be served by any model of the list", ("V2", "F1"),
         "    if new:\n", "    if False:\n"),
    rule("M55", "a later run is held to the run before it", ("V2",),
         "    new = here - _served_in(runs[0]) ", "    new = here - _served_in(runs[-2 if runs[1:] else 0]) "),
    rule("M56", "a failed call that said nothing of its key is let pass", ("K1", "K2"),
         "    if len(sources) < len(calls):\n",
         "    if len(sources) < sum(not line[\"failed\"] for line in calls):\n",
         cells=("K1[None-True]", "K2")),
    rule("M57", "after takes the records it is given", ("F1",),
         "    if [path.resolve() for path in args.records] != [path.resolve() for path in there]:\n",
         "    if not there:\n"),
    rule("M58", "a model outside the list is let pass", ("V1",),
         "    if here - set(served_models):\n", "    if False:\n"),
    rule("M59", "the script gives the ip an action", ("E1",),
         "         (\"IP\", \"ip\", IP, ()))\n", "         (\"IP\", \"ip\", IP, (\"web.get\",)))\n",
         path=SETUP),
    rule("M60", "the script takes any name", ("E2",),
         "        raise ValueError(f\"not a name this script is for: {engagement!r}\")\n",
         "        customer = \"CUST-TEST\"\n", path=SETUP),
]


if __name__ == "__main__":
    main({entry.id: entry for entry in CATALOGUE})
