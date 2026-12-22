# ruff: noqa: E501  -- the edits quote source lines verbatim; they must match exactly
"""The mutations of recon batch 1 (plan items 260-261), as runnable checks (see ``mutation_check.py``).

``python scripts/mutations_recon1.py --list`` names them. The table that names M1-M9 is the
pre-registered block of ``tests/test_recon1_dnsx.py``; M10 and M11 were added at B with the cells
X1 and X2, outside the block (plan item 261). Each runs named cells only.
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from mutation_check import Edit, Mutation, main  # noqa: E402

TABLE = "tests/test_recon1_dnsx.py"
ADAPTER = "tool_gateway/adapters/dnsx.py"
DISPATCH = "control_plane/orchestrator/dispatch.py"
HARNESS = "harness/observations.py"
BUILD = "tool_gateway/images/build_dnsx_image.sh"
LAB_DNS = "tool_gateway/images/lab_dns_server.py"
AD_TEST = "tests/test_dispatch_collection.py"

D1_ASN = ("test_D1_targets_dnsx_would_expand_are_refused[as15169]",
          "test_D1_targets_dnsx_would_expand_are_refused[AS1]")
D1_COMMA = "test_D1_targets_dnsx_would_expand_are_refused[comma]"
D2A = "test_D2a_the_command_exactly"
D2B = "test_D2b_no_update_check_one_resolver_and_no_mode_that_reaches_further"
D3A = "test_D3a_a_dns_server_outside_the_allowlist_is_refused_before_anything_runs"
D5B = "test_D5b_the_release_checksum_is_pinned_and_checked_before_use"
L1 = "test_L1_a_dnsx_observation_has_no_observed_identities"
L2 = "test_L2_a_name_read_from_a_record_is_introduced_by_untrusted"
AD1 = "test_AD1_ad_collect_gets_the_same_answer_from_the_shared_check"
N2 = "test_N2_everything_else_is_refused"
N3 = "test_N3_no_recursion"
AD_OUTSIDE = "test_dns_server_outside_network_allowlist_is_refused_as_unbuildable"
D4C = "test_D4c_a_nameserver_that_did_not_answer_is_not_an_empty_answer"
D4D = "test_D4d_every_query_refused_is_no_records"
X1 = "test_X1_a_nameserver_that_did_not_answer_is_a_failed_run_that_says_why"
X2 = "test_X2_no_output_and_no_warning_is_an_answer_with_no_records"


def cells(*names: str) -> tuple[str, ...]:
    return tuple(f"{TABLE}::{name}" for name in names)


CATALOGUE = [
    Mutation("RECON1-M1", "a name dnsx would read as an ASN is no longer refused", cells(*D1_ASN),
             edits=(Edit(ADAPTER, "    if _ASN.match(name):\n", "    if False:\n"),),
             targets=D1_ASN),
    Mutation("RECON1-M2", "the update check is no longer switched off", cells(D2A, D2B),
             edits=(Edit(ADAPTER, '"-resp", "-j", "-or", "-silent", "-nc", "-duc",',
                         '"-resp", "-j", "-or", "-silent", "-nc",'),),
             targets=(D2A, D2B)),
    Mutation("RECON1-M3", "the resolver flag is dropped (dnsx would ask its public list)", cells(D2A, D2B),
             edits=(Edit(ADAPTER, '"/usr/bin/dnsx", "-l", name, "-r", resolver, *RECORD_FLAGS,',
                         '"/usr/bin/dnsx", "-l", name, *RECORD_FLAGS,'),),
             targets=(D2A, D2B)),
    Mutation("RECON1-M4", "dispatch_scan no longer checks a plan's dns_server", cells(D3A),
             edits=(Edit(DISPATCH, "    if plan_dns_server is not None:\n", "    if False:\n"),),
             targets=(D3A,)),
    Mutation("RECON1-M5", "the harness gives dnsx rows observed identities", cells(L1, L2),
             edits=(Edit(HARNESS,
                         "    if row.tool != NMAP_TOOL:\n        return ()\n",
                         "    if row.tool == \"dnsx\":\n"
                         "        return tuple(v for r in row.derived_view.get(\"records\", ())\n"
                         "                     for k in (\"a\", \"cname\") for v in r.get(k, ()))\n"
                         "    if row.tool != NMAP_TOOL:\n        return ()\n"),),
             targets=(L1, L2)),
    Mutation("RECON1-M6", "the build script no longer checks the release's checksum", cells(D5B),
             edits=(Edit(BUILD, 'echo "${DNSX_SHA256}  ${zip}" | sha256sum -c - >/dev/null || {',
                         'true || {'),),
             targets=(D5B,)),
    Mutation("RECON1-M7", "lab-dns answers an A query for a name outside its table", cells(N2, N3),
             edits=(Edit(LAB_DNS, "    if cname is None:\n        return None\n",
                         "    if cname is None:\n"
                         "        return [_rr(qname, TYPE_A, \"10.96.75.80\")] if qtype == TYPE_A else None\n"),),
             targets=(N2, N3)),
    Mutation("RECON1-M8", "a comma in the target is no longer refused", cells(D1_COMMA),
             edits=(Edit(ADAPTER, '    if "," in name:\n', "    if False:\n"),),
             targets=(D1_COMMA,)),
    Mutation("RECON1-M9", "dispatch_collection no longer calls the shared check",
             cells(AD1) + (f"{AD_TEST}::{AD_OUTSIDE}",),
             edits=(Edit(DISPATCH,
                         "    dns_refusal = dns_server_outside_allowlist(plan.dns_server, allowlist)\n",
                         "    dns_refusal = None\n"),),
             targets=(AD1, AD_OUTSIDE)),
    # Added at B with X1 and X2 (plan item 261, the owner's condition 6): the two no-output cases
    # made one, each way.
    Mutation("RECON1-M10", "no output at all is read as a resolver that did not answer", cells(D4D, X2),
             edits=(Edit(ADAPTER, '    if _UNANSWERED.search(stderr or ""):\n',
                         '    if _UNANSWERED.search(stderr or "") or not (stdout or "").strip():\n'),),
             # D4d (in the block) goes red too, but on the exception the view raises, not on an
             # assertion: it is read as "other", so only X2 is a target.
             targets=(X2,)),
    Mutation("RECON1-M11", "a resolver that did not answer is read as no records", cells(D4C, X1),
             edits=(Edit(ADAPTER, '    if _UNANSWERED.search(stderr or ""):\n', "    if False:\n"),),
             targets=(D4C, X1)),
]

if __name__ == "__main__":
    main({m.id: m for m in CATALOGUE})
