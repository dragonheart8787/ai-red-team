# ruff: noqa: E501  -- the edits quote source lines verbatim; they must match exactly
"""The mutations of D69-TOOLS T3 (plan items 279-280), as runnable checks (``mutation_check.py``).

``python scripts/mutations_tools3.py --list`` names them. The table they are held against is the
pre-registered block of ``tests/test_tools3_fingerprint_harness.py``.
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from mutation_check import Edit, Mutation, main  # noqa: E402

TABLE = "tests/test_tools3_fingerprint_harness.py"
ALLOWLIST = "harness/action_allowlist.py"
OPTIONAL = "harness/optional_actions.py"
ADAPTER = "harness/loop_adapter.py"
STEP = "harness/worker_step.py"
SOURCE = "harness/source_evidence.py"
LEDGER = "harness/task_ledger.py"
WORKER = "agents/llm/worker_base.py"
DISPATCH = "control_plane/orchestrator/dispatch.py"
WHATWEB = "tool_gateway/adapters/whatweb.py"
SHADOW = "scripts/run_shadow.py"
READING = "scripts/shadow_lab/shadow_reading.py"

S1 = "test_S1_the_sets_are_closed_and_every_default_is_off"
S2 = "test_S2_without_it_nothing_a_model_is_given_changes"
S3 = "test_S3_the_digests_with_it_are_the_registered_ones"
S4 = "test_S4_without_web_get_it_does_not_start"
S6 = "test_S6_the_header_and_the_reading_have_its_name"
T1 = "test_T1_it_is_offered_on_a_cidr_scope_object_only"
T2 = "test_T2_a_target_that_is_not_an_ip_is_refused_and_counted"
Q1 = "test_Q1_a_reply_with_another_port_is_refused"
Q2 = "test_Q2_a_reply_with_a_path_outside_the_rule_is_refused"
Q3 = "test_Q3_a_proposal_past_the_worker_is_held_to_the_same"
R1 = "test_R1_the_newer_of_two_answers_of_one_url"
R2 = "test_R2_an_answer_of_another_url_is_not_it"
R3 = "test_R3_an_answer_that_may_not_be_read_is_not_it"
R5 = "test_R5_what_a_fingerprint_wrote_is_not_an_answer"
W1 = "test_W1_the_evidence_is_the_one_the_harness_found"
W2 = "test_W2_with_nothing_to_read_nothing_is_proposed"
W3 = "test_W3_propose_uses_what_work_found_and_no_other"
W4 = "test_W4_it_goes_with_no_proxy_and_in_whatwebs_image"
D1 = "test_D1_an_artifact_changed_since_is_refused_by_dispatch"
D2 = "test_D2_a_502_the_proxy_wrote_before_r47_is_refused_by_dispatch"
D3 = "test_D3_dispatch_does_not_rely_on_the_harnesss_choice"
L1 = "test_L1_a_fingerprint_is_told_from_the_web_get_of_the_same_path"
L2 = "test_L2_a_source_dispatch_refused_is_said_so"
X1 = "test_X1_each_fingerprint_reads_the_newest_answer_and_asks_no_one"


def one(id_: str, summary: str, run: tuple[str, ...], path: str, old: str, new: str,
        targets: tuple[str, ...] | None = None) -> Mutation:
    return Mutation(f"TOOLS3-{id_}", summary, tuple(f"{TABLE}::{name}" for name in run),
                    edits=(Edit(path, old, new),), targets=targets or run)


CATALOGUE = [
    one("M1", "the evidence id a proposal carried is taken", (W1, W2), ADAPTER,
        "        found = source_of(engagement_id, target)\n",
        "        found = proposal.target.get(SOURCE_EVIDENCE_KEY) or source_of(engagement_id, target)\n",
        targets=(W1 + "[models]", W2 + "[models]")),
    one("M2", "propose uses the id of the proposal it is given", (W3,), ADAPTER,
        "        source = self._sources.pop(carried.task_id, None)\n",
        "        source = carried.target.get(SOURCE_EVIDENCE_KEY)\n",
        targets=(W3 + "[after_work]", W3 + "[no_work]")),
    one("M3", "the URL is not compared", (R2,), SOURCE,
        "      AND r.normalized_params ->> 'url' = :url\n",
        "      AND (r.normalized_params ->> 'url' = :url OR true)\n"),
    one("M4", "the oldest answer is chosen", (R1, X1), SOURCE,
        "    ORDER BY e.created_at DESC, e.evidence_id DESC\n",
        "    ORDER BY e.created_at ASC, e.evidence_id ASC\n"),
    one("M5", "a run that failed is a source", (R3,), SOURCE,
        "      AND r.status = :succeeded\n",
        "      AND r.status IN (:succeeded, 'failed')\n", targets=(R3 + "[failed]",)),
    one("M6", "an answer that was truncated is a source", (R3,), SOURCE,
        "      AND COALESCE(e.derived_view -> '{OUTPUT_TRUNCATED}', 'false'::jsonb) = 'false'::jsonb\n",
        "", targets=(R3 + "[truncated]",)),
    one("M7", "an answer marked as the proxy's is a source", (R3,), SOURCE,
        "      AND (e.derived_view -> '{PROXY_ANSWER_KEY}') IS NULL\n", "",
        targets=(R3 + "[marked]",)),
    one("M8", "it may be turned on without web.get", (S4,), OPTIONAL,
        "    if optional.http_fingerprint and not optional.web_get:\n", "    if False:\n"),
    one("M9", "what is no web.get's evidence is a source", (R5,), SOURCE,
        "    WHERE c.action = :action\n", "    WHERE (c.action = :action OR true)\n"),
    one("M10", "a proposal with nothing to read goes on", (W2,), STEP,
        "    if not check_source_evidence(result.action, getattr(result.proposal, \"target\", None),\n"
        "                                 counter=refusals).allowed:\n",
        "    if False:\n"),
    one("M11", "the port and the path past the Worker are web.get's only", (Q3,), ALLOWLIST,
        "    if action not in WEB_REQUEST_ACTIONS:\n", "    if action != \"web.get\":\n"),
    one("M12", "the Worker's reply is held to them for web.get only", (Q1, Q2), WORKER,
        "        if action in WEB_REQUEST_ACTIONS and selected.web_ports:\n",
        "        if action == WEB_GET and selected.web_ports:\n"),
    one("M13", "the ledger has a web.get's request only", (L1,), LEDGER,
        "    if row[\"action\"] not in WEB_REQUEST_ACTIONS:\n",
        "    if row[\"action\"] != \"web.get\":\n"),
    one("M14", "dispatch's refusal of the source is \"other\" in the ledger", (L2,), LEDGER,
        "    (*FIXED_CODES, *REFUSAL_CODES, *NETWORK_REFUSALS, SOURCE_REFUSAL))\n",
        "    (*FIXED_CODES, *REFUSAL_CODES, *NETWORK_REFUSALS))\n"),
    one("M15", "it is on by default", (S1,), SHADOW,
        "REGISTERED_OPTIONAL_ACTIONS: tuple[str, ...] = ",      # the mutant's value, whatever is registered
        'REGISTERED_OPTIONAL_ACTIONS: tuple[str, ...] = ("web.get", "http.fingerprint") or '),
    one("M16", "the reading takes it without web.get", (S6,), READING,
        "            if \"http.fingerprint\" in optional and \"web.get\" not in optional:\n",
        "            if False:\n"),
    one("M17", "it is offered on an ip scope object", (T1,), ALLOWLIST,
        "\"http.fingerprint\": (\"cidr\",)}", "\"http.fingerprint\": (\"cidr\", \"ip\")}"),
    # the one definition is worker_base's since plan item 287
    one("M18", "it is offered for a name", (T2,), WORKER,
        "HTTP_FINGERPRINT: (\"ip\",)}", "HTTP_FINGERPRINT: (\"ip\", \"fqdn\")}",
        targets=(T2 + "[fqdn]",)),
    one("M19", "the ports are shown beside web.get only", (T1,), ALLOWLIST,
        "web_ports if set(WEB_REQUEST_ACTIONS) & set(actions) else ()",
        "web_ports if \"web.get\" in actions else ()"),
    one("M20", "propose does not ask whether it is on", (W3,), ADAPTER,
        "        if not self._optional.http_fingerprint:\n", "        if False:\n",
        targets=(W3 + "[off]",)),
    one("M21", "it runs in the image it was given", (W4,), ADAPTER,
        "            actor=self._actor, idempotency_key=idempotency_key,\n"
        "            **parameters_for(carried.action, sandbox=self._sandbox, values=self._optional))"
        "\n\n    # -- 10. complete",
        "            actor=self._actor, idempotency_key=idempotency_key, sandbox=self._sandbox)"
        "\n\n    # -- 10. complete"),
    one("M22", "what the model reads about it is shown with web.get alone", (S2,), WORKER,
        "        if HTTP_FINGERPRINT in actions:\n", "        if WEB_GET in actions:\n"),
    one("M23", "the model is not told what it reads", (S3,), WORKER,
        "        if HTTP_FINGERPRINT in actions:\n", "        if False:\n"),
    one("M24", "dispatch does not ask whether the source succeeded", (D3,), DISPATCH,
        "    if row[\"status\"] != SUCCEEDED:\n        raise whatweb.SourceRefused(",
        "    if False:\n        raise whatweb.SourceRefused(", targets=(D3 + "[failed-'failed', not succeeded]",)),
    one("M25", "dispatch does not ask whether it was truncated", (D3,), DISPATCH,
        "    if (row[\"derived_view\"] or {}).get(OUTPUT_TRUNCATED):\n        raise whatweb",
        "    if False:\n        raise whatweb", targets=(D3 + "[truncated-truncated]",)),
    one("M26", "dispatch does not compare the URL", (D3,), DISPATCH,
        "    if (row[\"normalized_params\"] or {}).get(\"url\") != url:\n", "    if False:\n",
        targets=(D3 + "[url-fetched another URL]",)),
    one("M27", "dispatch does not check the artifact's sha256", (D1,), DISPATCH,
        "    if hashlib.sha256(raw).hexdigest() != row[\"raw_sha256\"]:\n", "    if False:\n"),
    one("M28", "the proxy's own Server header is taken for the target's", (D2,), WHATWEB,
        "    if PROXY_SERVER.search(text):\n", "    if False:\n"),
]


if __name__ == "__main__":
    main({entry.id: entry for entry in CATALOGUE})
