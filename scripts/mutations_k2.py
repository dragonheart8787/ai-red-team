# ruff: noqa: E501  -- the edits quote source lines verbatim; they must match exactly
"""The mutations of K2a (plan items 249-250), as runnable checks (see ``mutation_check.py``).

``python scripts/mutations_k2.py --list`` names them. The table that names them is the
pre-registered block of ``tests/test_tool_conformance.py``. K2-S* break the scope script
(``scripts/check_tool_scope.py``) and must turn ``tests/test_tool_scope_check.py`` red; the
others break the conformance suite's check (C1), a deadline (B1, B2), a parser's shape check
(E1-E3) or the dispatcher's handling of a view that raises (V1), and must turn
``tests/test_tool_conformance.py`` red.
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from mutation_check import Edit, Mutation, main  # noqa: E402

SCOPE = "scripts/check_tool_scope.py"
SCOPE_TESTS = ("tests/test_tool_scope_check.py",)
CONFORMANCE = "tests/test_tool_conformance.py"
CONFORMANCE_TESTS = (CONFORMANCE,)
DISPATCH = "control_plane/orchestrator/dispatch.py"
B = "test_B_the_tool_is_told_to_stop_or_the_helper_is_the_bound"
E = "test_E_the_view_survives_garbage"

CATALOGUE = [
    Mutation("K2-S1", "the sandbox is let into the tool scope", SCOPE_TESTS,
             edits=(Edit(SCOPE, '    "tool_gateway/sandbox.py",\n', ""),
                    Edit(SCOPE, '    ("tool_gateway/adapters/*.py", "AMRC"),\n',
                         '    ("tool_gateway/*.py", "AMRC"),\n    ("tool_gateway/adapters/*.py", "AMRC"),\n')),
             targets=("test_S3_an_adapter_with_the_sandbox_is_out_and_only_the_sandbox_is_named",
                      "test_S19_a_staged_change_to_the_sandbox_is_out")),
    Mutation("K2-S2", "an empty difference is in scope", SCOPE_TESTS,
             edits=(Edit(SCOPE, '        return [Problem("", "", "空 diff")]\n', "        return []\n"),),
             targets=("test_S11_an_empty_difference_is_out",)),
    Mutation("K2-S3", "a deleted test file is judged by the lists only", SCOPE_TESTS,
             edits=(Edit(SCOPE, '    if status == "D" and path.startswith("tests/"):\n', "    if False:\n"),),
             targets=("test_S7_a_deleted_test_file_is_out",)),
    Mutation("K2-S4", "a rename is judged by its new path only", SCOPE_TESTS,
             edits=(Edit(SCOPE, "        for path in entry.paths:\n", "        for path in entry.paths[-1:]:\n"),),
             targets=("test_S6_a_rename_into_the_scope_is_judged_by_its_old_path_too",)),
    Mutation("K2-S5", "the canonical-path check is removed", SCOPE_TESTS,
             edits=(Edit(SCOPE, '    if not path or path.startswith("/") or posixpath.normpath(path) != path:\n',
                         "    if not path:\n"),),
             targets=("test_S9_a_path_that_is_not_canonical_is_out",)),
    Mutation("K2-S6", "a pattern is matched against the whole path (fnmatch's * crosses /)", SCOPE_TESTS,
             edits=(Edit(SCOPE, "    return len(p_parts) == len(g_parts) and all(\n",
                         "    return fnmatch.fnmatchcase(path, pattern) or len(p_parts) == len(g_parts) and all(\n"),),
             targets=("test_S10_a_subdirectory_of_the_adapters_is_out",)),
    Mutation("K2-C1", "the key-set check accepts rows for actions nobody registered", CONFORMANCE_TESTS,
             edits=(Edit(CONFORMANCE, "    if set(rows) != set(adapters):\n",
                         "    if not set(adapters) <= set(rows):\n"),),
             targets=("test_N1_the_key_set_check_reports_a_row_too_many_and_one_missing",)),
    Mutation("K2-B1", "gitleaks is not told to stop", CONFORMANCE_TESTS,
             edits=(Edit("tool_gateway/adapters/gitleaks.py",
                         '        "--timeout", str(tool_deadline(max_duration)),\n', ""),),
             targets=(f"{B}[code.secrets]",)),
    Mutation("K2-B2", "the code scans run without the deadline helper", CONFORMANCE_TESTS,
             edits=(Edit(DISPATCH, "                no_network=True,\n",
                         "                no_network=True, deadline_helper=None,\n"),),
             targets=(f"{B}[code.scan]", f"{B}[code.secrets]")),
    Mutation("K2-E1", "parse_graph takes any JSON document", CONFORMANCE_TESTS,
             edits=(Edit("tool_gateway/adapters/ad_collector.py",
                         '    if not isinstance(doc, dict):\n'
                         '        raise ValueError("collection output is not a JSON object")\n'
                         '    raw_nodes, raw_edges = doc.get("nodes", []), doc.get("edges", [])\n'
                         '    if not isinstance(raw_nodes, list) or not isinstance(raw_edges, list):\n'
                         '        raise ValueError("collection output\'s nodes and edges must be lists")\n'
                         '    for item, keys in [(n, _NODE_KEYS) for n in raw_nodes] + [(e, _EDGE_KEYS) for e in raw_edges]:\n'
                         '        if not isinstance(item, dict) or not all(isinstance(item.get(k), str) for k in keys):\n'
                         '            raise ValueError("collection output has a node or edge of the wrong shape")\n',
                         '    raw_nodes, raw_edges = doc.get("nodes", []), doc.get("edges", [])\n'),),
             targets=(f"{E}[ad_collector-wrongjson]", f"{E}[ad_collector-jsonlist]")),
    Mutation("K2-E2", "parse_findings takes any JSON document", CONFORMANCE_TESTS,
             edits=(Edit("tool_gateway/adapters/semgrep.py",
                         '    if not isinstance(doc, dict) or not isinstance(doc.get("results", []), list):\n'
                         '        raise ValueError("semgrep output is not a JSON object with a results list")\n',
                         ""),
                    Edit("tool_gateway/adapters/semgrep.py",
                         '            raise ValueError("semgrep output has a result of the wrong shape")\n',
                         "            pass\n")),
             targets=(f"{E}[semgrep-wrongjson]", f"{E}[semgrep-jsonlist]")),
    Mutation("K2-E3", "the browser's view takes a document that is not an object", CONFORMANCE_TESTS,
             edits=(Edit("tool_gateway/adapters/browser.py",
                         '    if not isinstance(parsed, dict):\n        parsed = {"parse_error": True}\n', ""),),
             targets=(f"{E}[browser-jsonlist]",)),
    Mutation("K2-V1", "a view that raises is not intercepted", CONFORMANCE_TESTS,
             edits=(Edit(DISPATCH,
                         "    try:\n"
                         "        view = view_fn(result.stdout, result.stderr)\n"
                         "    except Exception as exc:  # noqa: BLE001 - any failure of the view is this outcome\n"
                         '        logger.warning("run %s: derived view failed (%s)", started.run_id, type(exc).__name__)\n'
                         '        view = {"untrusted_content": True, "view_failed": type(exc).__name__}\n'
                         "        incomplete_reason = incomplete_reason or VIEW_FAILED\n",
                         "    view = view_fn(result.stdout, result.stderr)\n"),),
             targets=("test_V1_a_view_that_raises_ends_the_run_failed_not_running",)),
]

if __name__ == "__main__":
    main({m.id: m for m in CATALOGUE})
