# ruff: noqa: E501  -- the edits quote source lines verbatim; they must match exactly
"""The mutations of recon batch 2 (plan items 265-266), as runnable checks (``mutation_check.py``).

``python scripts/mutations_recon2.py --list`` names them. The table that names M1-M17 is the
pre-registered block of ``tests/test_recon2_whatweb.py``.
M18 is not in that table: it was added with D4 after the batch (plan item 268).
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from mutation_check import Edit, Mutation, main  # noqa: E402

TABLE = "tests/test_recon2_whatweb.py"
DISPATCH = "control_plane/orchestrator/dispatch.py"
ADAPTER = "tool_gateway/adapters/whatweb.py"
GRAPH = "control_plane/provenance/graph.py"
SCRIPT = "tool_gateway/images/build_whatweb_image.sh"


def cells(*names: str) -> tuple[str, ...]:
    return tuple(f"{TABLE}::{name}" for name in names)


I2 = "test_I2_a_web_post_runs_evidence_is_refused"
I3 = "test_I3_a_failed_web_get_run_is_refused"
I4 = "test_I4_a_truncated_web_get_run_is_refused"
I5 = "test_I5_a_source_of_another_url_is_refused"
I6 = "test_I6_a_raw_artifact_changed_after_it_was_recorded_is_refused"
A1 = "test_A1_the_argv_is_fixed"
P1 = "test_P1_a_second_stderr_marker_is_refused"
P2 = "test_P2_the_connect_reply_is_removed"
P3 = "test_P3_a_response_without_an_http1_status_line_is_refused"
P3_HTTP2 = P3 + "[http2]"
P4 = "test_P4_the_proxys_own_server_header_is_refused"
P5 = "test_P5_the_proxys_refusal_is_refused"
C1 = "test_C1_no_network_one_read_only_file_no_proxy"
V1 = "test_V1_the_view_is_the_whitelist"
V3 = "test_V3_an_unreadable_file_is_a_failed_run"
V4 = "test_V4_no_entry_or_two_is_a_failed_run"
S1 = "test_S1_a_source_from_before_r41_is_refused"
D1 = "test_D1_another_response_is_another_execution"
D4 = "test_D4_one_url_fetched_again_with_another_response_is_another_execution"
R1 = "test_R1_the_source_is_an_input_of_the_run"
R2 = "test_R2_why_reaches_the_source_and_its_capability"
B2 = "test_B2_the_checks_come_before_use"


def _drop(path: str, lines: str) -> tuple[Edit, ...]:
    return (Edit(path, lines, ""),)


CATALOGUE = [
    Mutation("RECON2-M1", "the source's action is not checked", cells(I2),
             edits=_drop(DISPATCH,
                         '    if row["action"] != FINGERPRINT_SOURCE_ACTION or row["tool"] != source_adapter.TOOL:\n'
                         '        raise whatweb.SourceRefused("the evidence was not produced by a web.get run")\n'),
             targets=(I2,)),
    Mutation("RECON2-M2", "the source run's status is not checked", cells(I3),
             edits=_drop(DISPATCH,
                         '    if row["status"] != SUCCEEDED:\n'
                         '        raise whatweb.SourceRefused(f"the web.get run is {row[\'status\']!r}, not succeeded")\n'),
             targets=(I3,)),
    Mutation("RECON2-M3", "the derived view's truncation flag is not checked", cells(I4),
             edits=_drop(DISPATCH,
                         '    if (row["derived_view"] or {}).get(OUTPUT_TRUNCATED):\n'
                         '        raise whatweb.SourceRefused("the web.get run\'s output was truncated")\n'),
             targets=(I4,)),
    Mutation("RECON2-M4", "the source run's URL is not checked", cells(I5),
             edits=_drop(DISPATCH,
                         '    if (row["normalized_params"] or {}).get("url") != url:\n'
                         '        raise whatweb.SourceRefused("the web.get run fetched another URL")\n'),
             targets=(I5,)),
    Mutation("RECON2-M5", "the source's sha256 is not checked", cells(I6),
             edits=_drop(DISPATCH,
                         '    if hashlib.sha256(raw).hexdigest() != row["raw_sha256"]:\n'
                         '        raise whatweb.SourceRefused("the raw artifact\'s sha256 is not the recorded one")\n'),
             targets=(I6,)),
    Mutation("RECON2-M6", "the stderr marker's count is not checked", cells(P1),
             edits=_drop(ADAPTER,
                         '    if text.count(STDERR_MARK) != 1:\n'
                         '        raise SourceRefused("the stderr marker does not occur exactly once")\n'),
             targets=(P1,)),
    Mutation("RECON2-M7", "the CONNECT reply is not removed", cells(P2),
             edits=(Edit(ADAPTER, "    response = _http.strip_connect_reply(stdout)\n",
                         "    response = stdout\n"),),
             targets=(P2,)),
    Mutation("RECON2-M8", "the status line is loosened to ^HTTP/", cells(P3_HTTP2),
             edits=(Edit(ADAPTER, 'STATUS_LINE = re.compile(r"^HTTP/1\\.[01] \\d{3} ")\n',
                         'STATUS_LINE = re.compile(r"^HTTP/")\n'),),
             targets=(P3_HTTP2,)),
    Mutation("RECON2-M9", "the proxy's own Server header is not refused", cells(P4, S1),
             edits=_drop(ADAPTER,
                         '    if PROXY_SERVER.search(text):\n'
                         '        raise SourceRefused("the response carries the egress proxy\'s own Server header")\n'),
             targets=(P4, S1)),
    Mutation("RECON2-M10", "the proxy's refusal header is not refused", cells(P5),
             edits=_drop(ADAPTER,
                         '    if PROXY_REFUSAL.search(text):\n'
                         '        raise SourceRefused("the response is the egress proxy\'s refusal")\n'),
             targets=(P5,)),
    Mutation("RECON2-M11", "the container is given a network", cells(C1),
             edits=(Edit(DISPATCH,
                         "                               adapter.CONTAINER_RESPONSE_PATH},\n"
                         "                engagement_id=engagement_id,\n"
                         "                no_network=True,  # only loopback: no proxy, no route anywhere\n",
                         "                               adapter.CONTAINER_RESPONSE_PATH},\n"
                         "                engagement_id=engagement_id,\n"),),
             targets=(C1,)),
    Mutation("RECON2-M12", "the view keeps each plugin's string", cells(V1),
             edits=(Edit(ADAPTER, '            for key in ("version", "os"):\n',
                         '            for key in ("version", "os", "string"):\n'),),
             targets=(V1,)),
    Mutation("RECON2-M13", "scan_incomplete_reason is not consulted", cells(V3, V4),
             edits=(Edit(DISPATCH,
                         "        incomplete_reason = (adapter.scan_incomplete_reason(ran.stdout, ran.stderr)\n"
                         "                             if ran.succeeded else None)\n",
                         "        incomplete_reason = None\n"),),
             targets=(V3, V4 + "[[]]", V4 + "[two]")),
    Mutation("RECON2-M14", "the input_of edge is not written", cells(R1, R2),
             edits=_drop(GRAPH,
                         '        if run["source"]:\n'
                         '            edge("evidence", run["source"], "tool_run", run["run_id"], INPUT_OF)\n'),
             targets=(R1, R2)),
    Mutation("RECON2-M15", "the source's sha256 is left out of the execution context", cells(D1),
             edits=(Edit(DISPATCH,
                         '    ctx = {**dict(execution_context or {}), "source_evidence_id": plan.source_evidence_id,\n'
                         '           "source_raw_sha256": source_sha256}\n',
                         '    ctx = {**dict(execution_context or {}), "source_evidence_id": plan.source_evidence_id}\n'),),
             targets=(D1,)),
    Mutation("RECON2-M16", "--follow-redirect=never is not in the argv", cells(A1),
             edits=(Edit(ADAPTER, '    "-a", "1", "--follow-redirect=never", "--max-redirects", "0",',
                         '    "-a", "1", "--max-redirects", "0",'),),
             targets=(A1,)),
    Mutation("RECON2-M17", "the build script does not check the commit id", cells(B2),
             edits=_drop(SCRIPT,
                         '[ "$got" = "$WHATWEB_COMMIT" ] || {\n'
                         '    echo "error: whatweb checkout is $got, not the pinned $WHATWEB_COMMIT" >&2\n'
                         '    exit 1\n'
                         '}\n'),
             targets=(B2,)),
    Mutation("RECON2-M18", "the fingerprint has neither the source's id nor its sha256 [review "
             "layer's task, item 268]", cells(D4),
             edits=(Edit(DISPATCH,
                         '           "source_raw_sha256": source_sha256}\n'
                         '    fingerprint = execution_fingerprint(\n'
                         '        engagement_id=engagement_id, tool=adapter.TOOL, tool_version=tool_version,\n'
                         '        normalized_target=target, normalized_params=plan.as_params(),\n'
                         '        execution_context=fingerprint_context(ctx, NO_EGRESS_ALLOWLIST),\n',
                         '           "source_raw_sha256": source_sha256}\n'
                         '    fingerprint = execution_fingerprint(\n'
                         '        engagement_id=engagement_id, tool=adapter.TOOL, tool_version=tool_version,\n'
                         '        normalized_target=target, normalized_params=plan.as_params(),\n'
                         '        execution_context=fingerprint_context(execution_context, NO_EGRESS_ALLOWLIST),\n'),),
             targets=(D4,)),
]

if __name__ == "__main__":
    main({m.id: m for m in CATALOGUE})
