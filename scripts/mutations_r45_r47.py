# ruff: noqa: E501  -- the edits quote source lines verbatim; they must match exactly
"""The mutations of R45 and R47 (plan items 276-278), as runnable checks (``mutation_check.py``).

``python scripts/mutations_r45_r47.py --list`` names them. The table they are held against is the
pre-registered block of ``tests/test_r45_r47_proxy_answers.py``. A mutation of the proxy is held
against the cells that run it in this process: the image is not built again.
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from mutation_check import Edit, Mutation, main  # noqa: E402

TABLE = "tests/test_r45_r47_proxy_answers.py"
PROXY = "tool_gateway/egress_proxy.py"
HTTP = "tool_gateway/adapters/_http.py"
GET = "tool_gateway/adapters/http_get.py"
POST = "tool_gateway/adapters/http_post.py"
BROWSER = "tool_gateway/adapters/browser.py"
RUNNER = "tool_gateway/browser_runner.py"
DISPATCH = "control_plane/orchestrator/dispatch.py"
OBSERVATIONS = "harness/observations.py"
LEDGER = "harness/task_ledger.py"

P1 = "test_P1_a_body_over_the_limit_is_not_read_to_its_end"
P2 = "test_P2_a_body_of_the_limit_is_passed_on_whole"
P3 = "test_P3_the_limit_is_above_curls_and_the_sandboxs"
P5 = "test_P5_every_answer_of_the_proxys_own_has_the_mark"
P6 = "test_P6_an_answer_cut_short_is_an_upstream_error"
P7 = "test_P7_the_origins_claim_to_the_mark_is_not_passed_on"
P8 = "test_P8_what_the_origin_wrote_is_not_in_the_proxys_answer"
P9 = "test_P9_the_same_two_rules_hold_in_a_tunnel"
V1 = "test_V1_the_mark_is_read"
V2 = "test_V2_the_text_of_the_mark_anywhere_else_says_nothing"
V3 = "test_V3_the_view_has_nothing_of_the_proxys_answer_and_all_of_the_targets"
R1 = "test_R1_a_run_the_proxy_answered_failed_and_is_not_kept"
R2 = "test_R2_a_refused_connect_has_its_reason_too"
R3 = "test_R3_the_targets_own_answer_is_what_it_was"
R4 = "test_R4_web_render_is_held_to_the_same"
R5 = "test_R5_it_establishes_no_target"
L1 = "test_L1_the_ledger_says_when_the_proxy_answered"
L2 = "test_L2_the_next_plan_is_told"
B1 = "test_B1_the_runner_says_whose_the_document_is"
X1 = "test_X1_over_http_an_answer_is_known_for_whose_it_is"
X2 = "test_X2_over_https_the_mark_is_found_in_both_places"


def one(id_: str, summary: str, run: tuple[str, ...], path: str, old: str, new: str,
        targets: tuple[str, ...] | None = None) -> Mutation:
    return Mutation(f"R45R47-{id_}", summary, tuple(f"{TABLE}::{name}" for name in run),
                    edits=(Edit(path, old, new),), targets=targets or run)


OWN_502 = "        _own_answer(handler, proxy, reason, 502)\n"
MARK = "    handler.send_header(REFUSAL_HEADER, reason)\n"
ASKED = "        incomplete_reason=completeness(ran.stdout, ran.stderr) if completeness else None,\n"
RETURNS = "    return _http.proxy_answer(stdout)\n"

CATALOGUE = [
    one("M1", "the body has no limit", (P1,), PROXY,
        "        if len(data) > MAX_RESPONSE_BYTES:\n", "        if False:\n"),
    one("M2", "a body of the limit is refused", (P2,), PROXY,
        "        if len(data) > MAX_RESPONSE_BYTES:\n", "        if len(data) >= MAX_RESPONSE_BYTES:\n"),
    one("M3", "the limit is curl's own default", (P3,), PROXY,
        "MAX_RESPONSE_BYTES = 8 * 1024 * 1024\n", "MAX_RESPONSE_BYTES = 262_144\n"),
    one("M4", "a body shorter than its length is passed on", (P6,), PROXY,
        "    if resp.length:\n", "    if False:\n", targets=(P6 + "[length]",)),
    one("M5", "a 502 has no mark", (P5, P6), PROXY, MARK,
        "    if status != 502:\n        handler.send_header(REFUSAL_HEADER, reason)\n",
        targets=(P5 + "[nothing_listens]", P6)),
    one("M6", "http.server's own errors have no mark", (P5,), PROXY,
        "        _own_answer(self, self.proxy, BAD_REQUEST, int(code))\n",
        "        super().send_error(code, message, explain)\n",
        targets=(P5 + "[unknown_method]", P5 + "[bad_line]", P5 + "[long_line]")),
    one("M7", "a body over the limit is called an upstream error", (P1,), PROXY,
        "        reason = RESPONSE_TOO_LARGE if isinstance(exc, ResponseTooLarge) else UPSTREAM_ERROR\n",
        "        reason = UPSTREAM_ERROR\n"),
    one("M8", "the origin's mark is passed on", (P7, P9), PROXY,
        "                 if not name.strip().lower().startswith(RESERVED_HEADER_PREFIX)]\n",
        "                 if True]\n", targets=(P7, P9 + "[1-200-marks1-1]")),
    one("M9", "only one spelling of it is removed", (P7,), PROXY,
        "                 if not name.strip().lower().startswith(RESERVED_HEADER_PREFIX)]\n",
        "                 if not name.startswith(\"X-Cyberorch-\")]\n"),
    one("M10", "what was removed is not counted", (P7, P9), PROXY,
        "        stripped_headers=len(resp_headers) - len(passed_on),\n", "",
        targets=(P7, P9 + "[1-200-marks1-1]")),
    one("M11", "the exception's text is in the answer", (P8,), PROXY, OWN_502,
        "        _own_answer(handler, proxy, reason, 502, str(exc))\n"),
    one("M12", "web.get does not look at the mark", (V1, R1), GET, RETURNS, "    return None\n",
        targets=(V1, R1)),
    one("M13", "web.post does not look at the mark", (V1, R1), POST, RETURNS, "    return None\n",
        targets=(V1, R1)),
    one("M14", "dispatch does not ask", (R1, R2, R4, X1, X2), DISPATCH, ASKED, ""),
    one("M15", "dispatch asks only when the exit code is 0", (R2, X2), DISPATCH, ASKED,
        "        incomplete_reason=(completeness(ran.stdout, ran.stderr)\n"
        "                           if completeness and ran.succeeded else None),\n",
        targets=(R2, X2 + "[connect]", X2 + "[no_leaf]")),
    one("M16", "a FAILED run is kept for the next proposal", (R1,), DISPATCH,
        "    return status, incomplete_reason, status == SUCCEEDED and not truncated\n",
        "    return status, incomplete_reason, not truncated\n"),
    one("M17", "the target's own 502 is a failure too", (R3, V3, X1), HTTP,
        "    if not _STATUS_LINE.match(next(lines)):\n",
        "    first = next(lines)\n    if \" 502 \" in first:\n        return PROXY_ANSWER_OTHER\n"
        "    if not _STATUS_LINE.match(first):\n",
        targets=(R3 + "[502-web.get]", R3 + "[502-web.post]", V3, X1)),
    one("M18", "the mark is looked for in the body", (V2,), HTTP,
        "        if not line:\n            return None\n        name, sep, value", "        name, sep, value",
        targets=(V2 + "[body]", V2 + "[second_response]", V2 + "[second_tunnel]")),
    one("M19", "a line is what splitlines makes of it", (V2,), HTTP,
        "    lines = iter(strip_connect_reply(stdout).split(\"\\n\"))\n",
        "    lines = iter(strip_connect_reply(stdout).splitlines() or [\"\"])\n",
        targets=(V2 + "[after_b]", V2 + "[after_1c]", V2 + "[after_85]")),
    one("M20", "the tunnel's reply is taken for the response", (V1, R1, X2), HTTP,
        "    lines = iter(strip_connect_reply(stdout).split(\"\\n\"))\n",
        "    lines = iter(stdout.split(\"\\n\"))\n",
        targets=(V1 + "[tunnel]", R1 + "[tunnel-web.get]", X2 + "[tunnel]")),
    one("M21", "the view is the proxy's response", (V3, R1), HTTP,
        "    stdout = \"\" if answered is not None else strip_connect_reply(stdout)\n",
        "    stdout = strip_connect_reply(stdout)\n"),
    one("M22", "a reason outside the set is written as it is", (V1,), HTTP,
        "    return code if code in PROXY_ANSWERS else PROXY_ANSWER_OTHER\n", "    return code\n",
        targets=(V1 + "[unknown]", V1 + "[empty]")),
    one("M23", "such a run establishes its target", (R5,), OBSERVATIONS,
        "    if isinstance(row.derived_view, Mapping) and PROXY_ANSWER_KEY in row.derived_view:\n",
        "    if False:\n"),
    one("M24", "the ledger does not say it", (L1, L2), LEDGER,
        "    if summary == STATE_EXECUTED and answers and answers[-1] is not None:\n", "    if False:\n"),
    one("M25", "the ledger writes what it finds", (L1, L2), LEDGER,
        "        return f\"{summary}:{answers[-1] if answers[-1] in PROXY_ANSWERS else OTHER}\"\n",
        "        return f\"{summary}:{answers[-1]}\"\n", targets=(L1,)),
    one("M26", "the runner does not look at the mark", (B1,), RUNNER,
        "    if answered is not None:\n", "    if False:\n"),
    one("M27", "web.render does not look at the mark", (R4,), BROWSER,
        "        return _proxy_answer(json.loads(stdout or \"{}\"))\n", "        return None\n",
        targets=(R4 + "[proxy]",)),
    one("M28", "dispatch asks only when the exit code is not 0", (R1, X1, X2), DISPATCH, ASKED,
        "        incomplete_reason=(completeness(ran.stdout, ran.stderr)\n"
        "                           if completeness and not ran.succeeded else None),\n",
        targets=(X1, X2 + "[tunnel]")),
]


if __name__ == "__main__":
    main({entry.id: entry for entry in CATALOGUE})
