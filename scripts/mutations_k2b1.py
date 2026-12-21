# ruff: noqa: E501  -- the edits quote source lines verbatim; they must match exactly
"""The mutations of K2b1 (plan items 251-252), as runnable checks (see ``mutation_check.py``).

``python scripts/mutations_k2b1.py --list`` names them. The table that names them is the
pre-registered block of ``tests/test_sandbox_output_cap.py``; each must turn some of its cells red.
A1 runs named cells only: with the cap never applied, F7's endless stream would never end.
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from mutation_check import Edit, Mutation, main  # noqa: E402

SANDBOX = "tool_gateway/sandbox.py"
CAPS = "tool_gateway/output_caps.py"
DISPATCH = "control_plane/orchestrator/dispatch.py"
TABLE = "tests/test_sandbox_output_cap.py"
TABLE_TESTS = (TABLE,)


def cells(*names: str) -> tuple[str, ...]:
    return tuple(f"{TABLE}::{name}" for name in names)


F2 = "test_f2_one_byte_over_is_cut_at_the_cap_flagged_and_killed"
F3 = "test_f3_stderr_over_its_cap"
F4 = "test_f4_both_over_in_one_frame"
F6 = "test_f6_the_stream_is_attached_before_start_and_logs_is_never_read"
F7 = "test_f7_reading_stops_at_the_cap"
F8 = "test_f8_an_invalid_cap_is_not_started_and_nothing_is_created"
F9 = "test_f9_a_stuck_reader_is_closed_and_the_output_counts_as_truncated"
F10 = "test_f10_the_defaults_are_the_global_max_and_256_kib_of_stderr"
R1 = "test_r1_a_real_container_over_its_cap_is_cut_and_killed"
O1 = "test_o1_a_truncated_json_tool_is_failed_with_output_truncated"

CATALOGUE = [
    Mutation("K2B1-A1", "the cap check never truncates", cells(F2, F3, F4, R1),
             edits=(Edit(SANDBOX, "        if len(data) > room:\n", "        if False:\n"),),
             targets=(F2, F3, F4, R1)),
    Mutation("K2B1-A2", "the truncation flags are hardcoded False", TABLE_TESTS,
             edits=(Edit(SANDBOX,
                         "                stdout_truncated=stdout_truncated, stderr_truncated=stderr_truncated,\n",
                         "                stdout_truncated=False, stderr_truncated=False,\n"),),
             targets=(F2, F3, F4, F9, F10, R1)),
    Mutation("K2B1-A3", "back to a whole read, then a cut", TABLE_TESTS,
             edits=(Edit(SANDBOX, "            reader.thread.start()\n", "            output_stream.close()\n"),
                    Edit(SANDBOX,
                         "            reader.thread.join(READER_JOIN_SECONDS)\n"
                         "            gave_up = reader.thread.is_alive()\n",
                         "            raw_out = container.logs(stdout=True, stderr=False)\n"
                         "            raw_err = container.logs(stdout=False, stderr=True)\n"
                         "            reader.kept[0].extend(raw_out[:stdout_cap])\n"
                         "            reader.kept[1].extend(raw_err[:stderr_cap])\n"
                         "            reader.truncated[:] = [len(raw_out) > stdout_cap, len(raw_err) > stderr_cap]\n"
                         "            reader.complete = True\n"
                         "            gave_up = False\n")),
             targets=(F6, F7, R1)),
    Mutation("K2B1-A4", "the global-cap check is removed", TABLE_TESTS,
             edits=(Edit(CAPS,
                         "    if value > SANDBOX_MAX_OUTPUT_BYTES:\n"
                         '        return f"a cap may not exceed SANDBOX_MAX_OUTPUT_BYTES ({SANDBOX_MAX_OUTPUT_BYTES})"\n',
                         ""),),
             targets=("test_c2_the_global_max_is_the_ceiling",
                      "test_c6_the_registry_refuses_to_load_with_a_cap_over_the_max",
                      f"{F8}[stdout_over_max]", f"{F8}[stderr_over_max]")),
    Mutation("K2B1-A5", "the adapter's own output_truncated overrides the dispatcher's", TABLE_TESTS,
             edits=(Edit(DISPATCH,
                         "    view.pop(OUTPUT_TRUNCATED, None)\n"
                         "    if result.stdout_truncated or result.stderr_truncated:\n",
                         "    if (result.stdout_truncated or result.stderr_truncated) and OUTPUT_TRUNCATED not in view:\n"),),
             targets=("test_p3_the_dispatchers_output_truncated_key_overrides_and_is_removed",)),
    Mutation("K2B1-A6", "a truncated run is made a dedup cache source", TABLE_TESTS,
             edits=(Edit(DISPATCH,
                         "                fresh_for_seconds=started.fresh_for_seconds if cacheable else None,\n",
                         "                fresh_for_seconds=started.fresh_for_seconds if status == SUCCEEDED else None,\n"),),
             targets=("test_o4_a_truncated_text_run_is_recorded_flagged_and_never_reused",)),
    Mutation("K2B1-A7", "a truncated JSON tool is recorded SUCCEEDED", TABLE_TESTS,
             edits=(Edit(DISPATCH,
                         "    if truncated and adapter.JSON_OUTPUT:\n"
                         "        incomplete_reason = OUTPUT_TRUNCATED\n", ""),),
             targets=(f"{O1}[ad.collect]", f"{O1}[code.scan]", f"{O1}[code.secrets]")),
]

if __name__ == "__main__":
    main({m.id: m for m in CATALOGUE})
