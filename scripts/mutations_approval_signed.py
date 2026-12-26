# ruff: noqa: E501  -- the edits quote source lines verbatim; they must match exactly
"""The mutations of the signed approval (D69-APPROVE, plan items 301, 302), as runnable checks
(``mutation_check.py``).

``python scripts/mutations_approval_signed.py --list`` names them. The table they are held against
is the pre-registered block of ``tests/test_approval_signed.py``. SGN-1 to SGN-12 are the twelve the
task names, seen from ``grant_approval`` and ``dispatch_approved``; the document's own are in
``scripts/mutations_approval_document.py``.
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from mutation_check import Edit, Mutation, main  # noqa: E402

TABLE = "tests/test_approval_signed.py"
DOC = "control_plane/api/approval_document.py"
GRANT = "control_plane/api/approvals.py"
RUN = "control_plane/api/approved_dispatch.py"
VALUES = "control_plane/api/execution_parameters.py"
LOOP = "harness/loop_adapter.py"
REFUSED = ("ApprovalError", "DocumentRefused")

E1N = "test_E1_a_name_is_no_approval"
E1 = "test_E1_no_signature_no_approval"
E2 = "test_E2_only_what_was_signed_is_approved"
E2O = "test_E2_a_proposal_the_document_lacks_and_another_engagements"
E3 = "test_E3_one_document"
E3T = "test_E3_two_at_the_same_moment"
E4 = "test_E4_a_row_is_not_an_approval"
E4B = "test_E4_another_proposals_document"
E4C = "test_E4_a_row_changed_while_it_was_looked_at"
E5 = "test_E5_no_longer_than_the_document"
E5S = "test_E5_as_short_as_asked"
E5L = "test_E5_after_its_time_it_is_not_dispatched"
E6 = "test_E6_who_approved"
H1 = "test_H1_it_runs_with_the_registered_values"
H2 = "test_H2_the_caller_gives_none_of_them"
H3 = "test_H3_the_loop_gives_what_it_gave"
H4 = "test_H4_registered_otherwise_since"
H6 = "test_H6_left_between_the_issue_and_the_dispatch_it_runs_for_nobody"
H5 = "test_H5_in_the_actions_own_image"
I1 = "test_I1_approved_denied_undecided"
I4 = "test_I4_what_comes_later_is_nothing_to_the_dispatch"
I2 = "test_I2_it_goes_on_after_a_break"
J1C = "test_J1_the_command"
J1W = "test_J1_the_web_console"
J1O = "test_J1_the_operator_console"
J1A = "test_J1_a_waiting_proposal_through_each"
J2 = "test_J2_nothing_given_can_replace_the_signers"
J3 = "test_J3_the_page_says_why"
R1 = "test_R1_revoked_and_finished"
R2 = "test_R2_only_what_is_approved_and_not_begun"
R3 = "test_R3_the_command"

VERIFY = "    verify_signature(document, signature, signers)\n"
CAUGHT = "        raise DocumentRefused(SIGNATURE_INVALID, f\"{type(exc).__name__}\") from exc\n"
COMMAND = "                [SSH_KEYGEN, \"-Y\", \"verify\", \"-f\", str(directory / \"signers\"), \"-I\", IDENTITY,\n                 \"-n\", NAMESPACE, \"-s\", str(directory / \"signature\")],\n"
NONE = "    if document is None or signature is None or approver is not None:\n        raise _refusal("
RECHECK = "        refused = _document_refusal(engagement_id, proposal, approved)\n"
CALLER = "        if any(value is not None for value in given.values()):\n"


def cells(targets):
    return tuple(f"{TABLE}::{name}" for name in targets)


def one(ident, summary, targets, old, new, *, path=GRANT, **extra):
    return Mutation(ident, summary, cells(targets), edits=(Edit(path, old, new),), targets=targets,
                    **extra)


CATALOGUE = [
    one("SGN-1", "the signature is not checked", (E2, E4), VERIFY, "", path=DOC, allowed_errors=REFUSED),
    one("SGN-2", "only the signature is checked, not the proposal", (E2O,), "    if decision is None:\n", "    if False:\n",
        path=DOC, allowed_errors=(*REFUSED, "ValueError")),
    Mutation("SGN-3", "another proposal's block is made and compared", cells((E2, E4B)), targets=(E2, E4B), allowed_errors=REFUSED, edits=(
        Edit(DOC, "    block = _block(conn, rows, ids.index(proposal_id), registration", "    block = _block(conn, rows, 0, registration"),
        Edit(DOC, "parts[ids.index(proposal_id)] + ", "parts[0] + "))),
    one("SGN-4", "UNDECIDED counts as APPROVE", (E2, E4, I1), "    if decision != APPROVE:\n",
        "    if decision not in (APPROVE, UNDECIDED):\n", path=DOC),
    one("SGN-5", "the time is not looked at", (E2, E5L), "    if now >= until:\n", "    if False:\n", path=DOC),
    one("SGN-6", "the approval may outlast the document", (E5,), "min(fields[\"valid_until\"], verified.not_valid_after)", "fields[\"valid_until\"]"),
    Mutation("SGN-7", "an empty signers' file lets anything pass", cells((E2,)), targets=(E2,), edits=(
        Edit(DOC, "    line = re.fullmatch(\n", "    if not content.strip():\n        return b\"\", \"SHA256:\"\n    line = re.fullmatch(\n"),
        Edit(DOC, VERIFY, "    if signers:\n    " + VERIFY))),
    one("SGN-8", "without ssh-keygen everything is signed", (E2,), CAUGHT,
        "        if isinstance(exc, OSError):\n            return\n" + CAUGHT, path=DOC),
    one("SGN-9", "check-novalidate is asked", (E2,), COMMAND,
        "                [SSH_KEYGEN, \"-Y\", \"check-novalidate\", \"-n\", NAMESPACE, \"-s\",\n                 str(directory / \"signature\")],\n", path=DOC, allowed_errors=REFUSED),
    one("SGN-10", "the caller's values are taken", (H2,), CALLER, "        if False:\n", path=RUN),
    one("SGN-11", "the dispatch does not check again", (E4, E4B, E4C, E5L, H4), RECHECK, "        refused = None\n", path=RUN),
    one("SGN-12", "engagements named ENG-SIM are exempt", (E1, J1W, J2), NONE,
        "    if engagement_id.startswith(\"ENG-SIM-\"):\n        return ApprovalOutcome(\"APPR-0\", proposal_id, approved_scope)\n" + NONE,
        allowed_errors=REFUSED),
    one("SGN-13", "engagements named ENG-TEST are exempt", (E1, J1C, J1A, J2), NONE,
        "    if engagement_id.startswith(\"ENG-TEST-\") and not document:\n        return ApprovalOutcome(\"APPR-0\", proposal_id, approved_scope)\n" + NONE,
        allowed_errors=REFUSED),
    one("SGN-14", "a missing signature is enough with a document", (E1,), NONE,
        "    if document is None:\n        raise _refusal(", allowed_errors=(*REFUSED, "AttributeError")),
    one("SGN-15", "two documents are looked at side by side", (E3T,),
        "    conn.execute(text(\"SELECT pg_advisory_xact_lock(hashtextextended(:key, 0))\"),\n                 {\"key\": f\"approval:{engagement_id}\"})\n", ""),
    one("SGN-16", "a second document is taken", (E3, E3T), "    if approved or used:\n", "    if used:\n", path=DOC),
    one("SGN-17", "as long as the document, whatever was asked", (E5S,), "min(fields[\"valid_until\"], verified.not_valid_after)", "verified.not_valid_after"),
    one("SGN-18", "the approval names no key", (E6,), "    approver = f\"{approval_document.IDENTITY} {verified.signer}\"\n", "    approver = approval_document.IDENTITY\n"),
    one("SGN-19", "the audit does not name the document", (E6,), "\"document_sha256\": verified.sha256, ", "", allowed_errors=("KeyError",)),
    one("SGN-20", "the kept execution values are not compared", (E4,), "    if _normalised(now) != approved.get(\"execution\"):\n", "    if False:\n", path=RUN),
    one("SGN-21", "what is checked need not be what was read", (E4C,), "            if any(present[name] != proposal[name] for name in present):\n", "            if False:\n", path=RUN),
    one("SGN-22", "a row without a document is an old one, and passes", (E4,), "        return approval_document.SIGNATURE_REQUIRED\n", "        return None\n", path=RUN),
    one("SGN-23", "the caller's values are refused for two of the three", (H2,), "REGISTERED_VALUES = (DNS_RESOLVE, WEB_GET, HTTP_FINGERPRINT)\n",
        "REGISTERED_VALUES = (DNS_RESOLVE, WEB_GET)\n", path=VALUES),
    one("SGN-24", "a dns.resolve gets no network of its own", (H1, H3), "    if action == DNS_RESOLVE:\n", "    if False:\n", path=VALUES),
    one("SGN-25", "a web.get gets no proxy", (H1, H3), "    if action == WEB_GET:\n", "    if False:\n", path=VALUES),
    one("SGN-26", "every action runs in the caller's image", (H3, H5), "{\"sandbox\": sandbox_for_action(action, sandbox)}", "{\"sandbox\": sandbox}", path=VALUES),
    one("SGN-27", "the two networks change places", (H1, H3),
        "RunProxy(tool_network=values.web_tool_network,\n                                         target_network=values.web_target_network)",
        "RunProxy(tool_network=values.web_target_network,\n                                         target_network=values.web_tool_network)", path=VALUES),
    one("SGN-28", "a scan runs in a copy of the loop's sandbox", (H3,),
        "        return {\"sandbox\": sandbox}\n", "        return {\"sandbox\": copy.copy(sandbox)}\n", path=VALUES),
    one("SGN-29", "a document that has begun is refused to its others", (I2,), "if begun else \"\"\n", "if False else \"\"\n", path=DOC, allowed_errors=REFUSED),
    one("SGN-30", "the dispatch asks whether others wait", (I4,), "    if not approved and {row[", "    if {row[", path=DOC),
    one("SGN-31", "the dispatch asks whether it was used", (I2,), "begun=None if approved else True)\n", "begun=False if approved else True)\n", path=DOC),
    one("SGN-32", "the command ends well", (J1C, J1A), "        print(f\"refused: {exc}\", file=sys.stderr)\n    return 2\n", "        print(f\"refused: {exc}\", file=sys.stderr)\n    return 0\n", path="scripts/approvals.py"),
    one("SGN-42", "a name beside the signature does no harm", (E1N,), " or approver is not None:\n", ":\n"),
    Mutation("SGN-43", "the operator console approves without asking", cells((J1O,)), targets=(J1O,), edits=(
        Edit("operator_console/app.py", "                grant_approval(conn, engagement_id=eid, proposal_id=pid)\n", "                pass\n"),
        Edit("operator_console/app.py", "        raise HTTPException(status_code=409, detail=\"signature_required\")\n", "        return {}\n"))),
    one("SGN-34", "the operator console's button can be pressed", (J3,), "class=\"button primary\" disabled aria", "class=\"button primary\" aria", path="operator_console/static/index.html"),
    one("SGN-36", "a revoked one waits again", (R1, R3), "expected=stages.APPROVED, new=stages.CLOSED,\n                    detail=APPROVAL_REVOKED)", "expected=stages.APPROVED, new=stages.AWAITING_APPROVAL,\n                    detail=APPROVAL_REVOKED)"),
    one("SGN-37", "the approval's row stays good", (R1,), "\"UPDATE approvals SET revoked = TRUE WHERE", "\"UPDATE approvals SET revoked = revoked WHERE"),
    one("SGN-38", "a closed one is listed as waiting", (R1,), "            WHERE decision = :ha AND pipeline_stage = :waits\n", "            WHERE decision = :ha AND :waits <> ''\n"),
    one("SGN-39", "nobody need be named", (R2,), "    if not revoker:\n", "    if False:\n", allowed_errors=("AuditError", "ValueError", "IntegrityError")),
    Mutation("SGN-40", "one that has run can be revoked, by both checks", cells((R2,)), targets=(R2,), edits=(
        Edit(GRANT, "             \"AND pipeline_stage = :approved\"),\n", "             \"AND :approved <> ''\"),\n"),
        Edit(GRANT, "expected=stages.APPROVED, new=stages.CLOSED,\n                    detail=APPROVAL_REVOKED)", "expected=(stages.APPROVED, stages.RECORDED), new=stages.CLOSED,\n                    detail=APPROVAL_REVOKED)"))),
    one("SGN-44", "an approved proposal's capability runs for whoever finds it", (H6,), "    if capability.approval_id is not None and not run.revalidated:\n", "    if False:\n", path="control_plane/api/function_api.py"),
    one("SGN-41", "the document kept is not the one signed", (E6,), "\"text\": verified.text, \"signature\"", "\"text\": verified.text.strip(), \"signature\""),
]


if __name__ == "__main__":
    main({entry.id: entry for entry in CATALOGUE})
