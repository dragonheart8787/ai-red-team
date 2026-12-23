# ruff: noqa: E501  -- the edits quote source lines verbatim; they must match exactly
"""The mutations of R41 (plan items 263-264), as runnable checks (see ``mutation_check.py``).

``python scripts/mutations_r41.py --list`` names them. The table that names M1-M6 is the
pre-registered block of ``tests/test_r41_http_response.py``. M2 removes the ALLOW access record of
a forwarded response, in place of removing log_request, which is an equivalent mutation (the
proxy's handlers make log_message a no-op; plan item 263). Each runs named cells only; the lab
cells P6a/P6b are not among them (a mutation edits the source, not the proxy image).
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from mutation_check import Edit, Mutation, main  # noqa: E402

TABLE = "tests/test_r41_http_response.py"
PROXY = "tool_gateway/egress_proxy.py"
HTTP = "tool_gateway/adapters/_http.py"

P1 = "test_P1_the_origins_server_and_date_are_the_only_ones"
P2 = "test_P2_an_origin_without_server_or_date_gets_neither"
P3 = "test_P3_the_origins_date_alone"
P7 = "test_P7_a_forwarded_response_is_in_the_access_log"
W1 = "test_W1_after_a_connect_reply_the_view_is_the_origins"
W2 = "test_W2_a_redirect_over_https_is_seen"
W3 = "test_W3_a_404_over_https_is_a_404"
W4 = "test_W4_the_text_inside_a_body_is_left_alone"
W5 = "test_W5_a_connect_reply_with_no_response_after_it_is_not_stripped"
W6 = "test_W6_web_post_reads_the_same"
W7 = "test_W7_dispatch_records_the_origins_redirect"


def cells(*names: str) -> tuple[str, ...]:
    return tuple(f"{TABLE}::{name}" for name in names)


CATALOGUE = [
    Mutation("R41-M1", "the proxy's send_response is back (its own Server and Date first)", cells(P1, P2, P3),
             edits=(Edit(PROXY, "    handler.log_request(status)\n    handler.send_response_only(status)\n",
                         "    handler.send_response(status)\n"),),
             targets=(P1, P2, P3)),
    Mutation("R41-M2", "a forwarded response is no longer in the proxy's access log", cells(P7),
             edits=(Edit(PROXY,
                         "    proxy.record(AccessRecord(\n"
                         "        method=method, url=url, host=host, port=port,\n"
                         "        decision=\"ALLOW\", status=status,\n"
                         "        stripped_headers=len(resp_headers) - len(passed_on),\n"
                         "    ))\n", ""),),
             targets=(P7,)),
    Mutation("R41-M3", "the CONNECT reply is not stripped", cells(W1, W2, W3, W6, W7),
             edits=(Edit(HTTP, "    stdout = \"\" if answered is not None else strip_connect_reply(stdout)\n",
                         "    stdout = \"\" if answered is not None else stdout\n"),),
             # W1 and W6 go red too, but on a KeyError (headers has no "server" at all), not on an
             # assertion: they are read as "other", so the targets are W2, W3 and W7 (plan item 264).
             targets=(W2, W3, W7)),
    Mutation("R41-M4", "the CONNECT reply text is stripped wherever it occurs", cells(W4),
             edits=(Edit(HTTP,
                         "    rest = stdout[len(CONNECT_REPLY):]\n"
                         "    if stdout.startswith(CONNECT_REPLY) and _STATUS_LINE.match(rest):\n"
                         "        return rest\n"
                         "    return stdout\n",
                         "    return stdout.replace(CONNECT_REPLY, \"\")\n"),),
             targets=(W4,)),
    Mutation("R41-M5", "the CONNECT reply is stripped with no status line after it", cells(W5),
             edits=(Edit(HTTP, "    if stdout.startswith(CONNECT_REPLY) and _STATUS_LINE.match(rest):\n",
                         "    if stdout.startswith(CONNECT_REPLY):\n"),),
             targets=(W5,)),
    Mutation("R41-M6", "only the CONNECT reply's first line is stripped", cells(W1),
             edits=(Edit(HTTP, "        return rest\n",
                         "        return stdout[stdout.index(\"\\r\\n\") + 2:]\n"),),
             targets=(W1,)),
]

if __name__ == "__main__":
    main({m.id: m for m in CATALOGUE})
