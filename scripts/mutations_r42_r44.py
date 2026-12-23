# ruff: noqa: E501  -- the edits quote source lines verbatim; they must match exactly
"""The mutations of R42, R43 and R44 (plan items 272-273), as runnable checks (``mutation_check.py``).

``python scripts/mutations_r42_r44.py --list`` names them. The table they are held against is the
pre-registered block of ``tests/test_r42_r44_web_targets.py``.
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from mutation_check import Edit, Mutation, main  # noqa: E402

TABLE = "tests/test_r42_r44_web_targets.py"
HTTP = "tool_gateway/adapters/_http.py"
BROWSER = "tool_gateway/adapters/browser.py"
OBSERVATIONS = "harness/observations.py"

H2 = "test_H2_anything_else_is_refused"
H3 = "test_H3_web_render_takes_a_scheme_and_nothing_else"
H4 = "test_H4_an_ipv6_address_is_written_as_it_was"
H5 = "test_H5_an_https_target_is_refused_with_and_without_a_ca"
H6 = "test_H6_a_url_target_is_refused_before_a_run"
V1 = "test_V1_the_view_has_a_limit"
V2 = "test_V2_what_is_left_out_is_counted_and_what_is_kept_is_whole"
V3 = "test_V3_an_item_over_its_limit_is_left_out_whole"
V4 = "test_V4_the_redirect_is_never_left_out_for_room"
V5 = "test_V5_a_location_over_its_limit_is_cut_and_marked"
V7 = "test_V7_a_content_type_over_the_limit_is_not_shown"
V8 = "test_V8_a_name_left_out_is_seen_by_neither_the_model_nor_step_3"
V9 = "test_V9_dispatchs_own_mark_still_fits"
P1 = "test_P1_an_allowed_run_establishes_its_own_target"
P5 = "test_P5_a_run_a_person_approved_establishes_nothing"
P6 = "test_P6_a_run_whose_proposal_was_introduced_establishes_nothing"
P7 = "test_P7_another_engagements_run_establishes_nothing"
P8 = "test_P8_no_run_or_no_target_establishes_nothing"
P9 = "test_P9_a_target_once_introduced_is_not_lowered"


def one(id_: str, summary: str, run: tuple[str, ...], path: str, old: str, new: str,
        targets: tuple[str, ...] | None = None) -> Mutation:
    return Mutation(f"R42R44-{id_}", summary, tuple(f"{TABLE}::{name}" for name in run),
                    edits=(Edit(path, old, new),), targets=targets or run)


CATALOGUE = [
    one("M1", "R42: request_target does not check the host", (H2, H5, H6), HTTP,
        "    host = single_host(target)\n", "    host = target\n"),
    one("M2", "R42: a value the canonicalizer can repair is taken as it is", (H2,), HTTP,
        "                if normalize(target) == target:\n",
        "                if normalize(target):\n",
        targets=(H2 + "[web.get-space_around]", H2 + "[web.get-upper]")),
    one("M3", "R42: web.render cuts the target at the first / and : again", (H3, H4), BROWSER,
        "    bare = _http.single_host(bare)\n",
        '    bare = bare.split("/", 1)[0].split(":", 1)[0]\n',
        targets=(H3 + "[url]", H3 + "[userinfo]", H4 + "[web.render]")),
    one("M4", "R43: no limit on the number of candidate targets", (V2,), HTTP,
        'len(view["candidate_targets"]) >= MAX_CANDIDATE_TARGETS', "False",
        targets=(V2 + "[get-links]",)),
    one("M5", "R43: no limit on a candidate target's length", (V3,), HTTP,
        "MAX_CANDIDATE_CHARS = 512\n", "MAX_CANDIDATE_CHARS = 10 ** 9\n",
        targets=(V3 + "[candidate]",)),
    one("M6", "R43: no limit on the number of headers", (V2,), HTTP,
        'len(view["headers"]) >= MAX_HEADERS', "False", targets=(V2 + "[get-links]",)),
    one("M7", "R43: no limit on a header's length", (V3, V7), HTTP,
        "MAX_HEADER_CHARS = 512\n", "MAX_HEADER_CHARS = 10 ** 9\n",
        targets=(V3 + "[value]", V3 + "[name]", V7)),
    one("M8", "R43: a Location is not cut", (V4, V5), HTTP,
        "MAX_LOCATION_CHARS = 2048\n", "MAX_LOCATION_CHARS = 10 ** 9\n",
        targets=(V4, V5 + "[1]")),
    one("M9", "R43: the body excerpt is counted before it is escaped", (V1,), HTTP,
        "MAX_BODY_CHARS = 8192\n", "MAX_BODY_CHARS = 10 ** 9\n", targets=(V1 + "[get-control]",)),
    one("M10", "R43: the stderr excerpt is counted before it is escaped", (V1,), HTTP,
        "MAX_STDERR_CHARS = 2048\n", "MAX_STDERR_CHARS = 10 ** 9\n",
        targets=(V1 + "[get-control]",)),
    one("M11", "R43: no limit in all", (V1,), HTTP,
        "VIEW_MAX_CHARS = 16384\n", "VIEW_MAX_CHARS = 10 ** 9\n", targets=(V1 + "[get-headers]",)),
    one("M12", "R43: dropped_headers is always 0", (V2,), HTTP,
        '    view["dropped_headers"] = len(headers) - len(view["headers"])\n',
        '    view["dropped_headers"] = 0\n', targets=(V2 + "[get-headers]",)),
    one("M13", "R43: dropped_candidate_targets is always 0", (V2,), HTTP,
        '    view["dropped_candidate_targets"] = len(candidates) - len(view["candidate_targets"])\n',
        '    view["dropped_candidate_targets"] = 0\n', targets=(V2 + "[get-links]",)),
    one("M14", "R43: a cut Location is not marked", (V4, V5), HTTP,
        '        "location_truncated": location_kept != location,\n',
        '        "location_truncated": False,\n', targets=(V4, V5 + "[1]")),
    one("M15", "R43: a candidate over its limit is cut instead of left out", (V3,), HTTP,
        "        if size - len('\"\", ') > MAX_CANDIDATE_CHARS:\n            continue\n",
        "        if size - len('\"\", ') > MAX_CANDIDATE_CHARS:\n"
        "            candidate = _cut(candidate, MAX_CANDIDATE_CHARS)\n",
        targets=(V3 + "[candidate]",)),
    one("M16", "R44: the window reads the old column", (P1, P9), OBSERVATIONS,
        "           r.normalized_target AS requested_target,\n",
        "           r.normalized_params->>'target' AS requested_target,\n"),
    one("M17", "R44: a run of any decision establishes its target", (P5,), OBSERVATIONS,
        '    if row.proposal_decision != "ALLOW":\n        return None\n', ""),
    one("M18", "R44: an introduced proposal's run establishes its target", (P6,), OBSERVATIONS,
        "    if row.proposal_introduced_by_untrusted is not False:\n        return None\n", ""),
    one("M19", "R44: evidence with no run establishes a target", (P8,), OBSERVATIONS,
        "    if row.run_id is None:\n        return None\n", "", targets=(P8 + "[no_run]",)),
    one("M20", "R44: an empty target is returned", (P8,), OBSERVATIONS,
        "    if not isinstance(target, str) or not target.strip():\n        return None\n", "",
        targets=(P8 + "[empty]",)),
    one("M21", "R44: the proposal is joined across engagements", (P7,), OBSERVATIONS,
        "                                  AND p.engagement_id = r.engagement_id\n"
        "                                  AND r.engagement_id = e.engagement_id\n", ""),
    one("M22", "R43: the view keeps no room for dispatch's mark", (V9,), HTTP,
        "VIEW_RESERVED_CHARS = 64\n", "VIEW_RESERVED_CHARS = 0\n"),
]

if __name__ == "__main__":
    main({m.id: m for m in CATALOGUE})
