# ruff: noqa: E501  -- the edits quote source lines verbatim; they must match exactly
"""The mutations of the decision document (D69-APPROVE, plan items 299, 300), as runnable checks
(``mutation_check.py``).

``python scripts/mutations_approval_document.py --list`` names them. The table they are held against
is the pre-registered block of ``tests/test_approval_document.py``. Where a mutation refuses what a
cell takes, the cell ends on the refusal itself, which is the finding (``allowed_errors``).
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from mutation_check import Edit, Mutation, main  # noqa: E402

TABLE = "tests/test_approval_document.py"
DOC = "control_plane/api/approval_document.py"
CLI = "scripts/approvals.py"
REFUSED = ("DocumentRefused",)

A1 = "test_A1_the_whole_document"
A1S = "test_A1_a_scan_that_names_nothing_shows_what_it_would_run_with"
A2 = "test_A2_made_twice"
A3 = "test_A3_what_a_model_wrote_stays_on_its_line"
A4 = "test_A4_a_long_value"
A5 = "test_A5_every_field_of_a_model_is_there_when_it_is_empty"
A6 = "test_A6_all_of_the_reviewers_hints"
A7 = "test_A7_a_reason_has_to_be_visible"
A7V = "test_A7_and_what_is_visible_has_its_reason"
A7N = "test_A7_no_reason_or_an_unknown_one"
A8 = "test_A8_the_reviewers_opinion_has_to_be_found_once_and_agree"
A9 = "test_A9_the_order_and_the_same_effect"
A10 = "test_A10_only_a_registered_engagement_has_a_document"
A10W = "test_A10_nothing_waits"
A11 = "test_A11_a_fact_that_is_not_one_printable_line"
A12 = "test_A12_a_value_that_is_not_registered"
A12V = "test_A12_a_value_that_is_another"
A13 = "test_A13_the_evidence_it_reads"
A13N = "test_A13_a_newer_fetch_before_it_was_written"
B2 = "test_B2_anything_else_is_not_signed"
B3 = "test_B3_without_an_answer_of_ssh_keygen_nothing_is_signed"
B4 = "test_B4_the_call"
B5 = "test_B5_what_is_constant_has_no_parameter_and_no_environment"
B6 = "test_B6_the_signers_file_has_one_form"
B7 = "test_B7_the_signers_file_is_the_registered_one"
B8 = "test_B8_no_environment_variable_changes_the_answer"
B10 = "test_B10_other_decision_lines"
C1 = "test_C1_what_is_normal_leaves_it_valid"
C2 = "test_C2_the_others_of_it_may_have_been_decided"
D1 = "test_D1_a_change_ends_it"
D1N = "test_D1_the_nameserver_and_its_network"
D2 = "test_D2_one_more_and_one_fewer"
E1 = "test_E1_altered_after_signing"
E2 = "test_E2_a_request_that_leaves_one_out"
E3 = "test_E3_another_engagements_or_registrations"
E4 = "test_E4_its_time"
E5 = "test_E5_a_document_is_used_once"
E5A = "test_E5_after_an_approval_by_a_document"
E6 = "test_E6_for_one_proposal_only_what_was_approved"
E7 = "test_E7_what_was_signed_is_the_committed_request"
S1 = "test_S1_show_is_the_documents_text"
S2 = "test_S2_show_without_a_registration"
S3 = "test_S3_the_command"

VERIFY = "    verify_signature(document, signature, signers)\n"
CODE = "        if done.returncode != 0:\n"
COMMAND = "                [SSH_KEYGEN, \"-Y\", \"verify\", \"-f\", str(directory / \"signers\"), \"-I\", IDENTITY,\n                 \"-n\", NAMESPACE, \"-s\", str(directory / \"signature\")],\n"
CAUGHT = "        raise DocumentRefused(SIGNATURE_INVALID, f\"{type(exc).__name__}\") from exc\n"
WRONG = "    wrong = sorted({name for name in reasons if not seen.get(name, False)}\n                   | {name for name, holds in always.items() if holds and name not in reasons})\n"


def cells(targets):
    """The cells it is held against, and no others: the whole table takes a minute."""
    return tuple(f"{TABLE}::{name}" for name in targets)


def one(ident, summary, targets, old, new, *, path=DOC, **extra):
    return Mutation(ident, summary, cells(targets), edits=(Edit(path, old, new),), targets=targets,
                    **extra)


CATALOGUE = [
    one("DOC-1", "the signature is not checked", (B2, B8, E1), VERIFY, "",
        allowed_errors=REFUSED),
    one("DOC-2", "only the signature is checked, not the proposal", (E6,),
        "    if decision is None:\n", "    if False:\n", allowed_errors=(*REFUSED, "ValueError")),
    one("DOC-3", "UNDECIDED counts as APPROVE", (E6,),
        "    if decision != APPROVE:\n", "    if decision not in (APPROVE, UNDECIDED):\n"),
    one("DOC-4", "DENY counts as APPROVE", (E6,),
        "    if decision != APPROVE:\n", "    if decision == UNDECIDED:\n"),
    one("DOC-5", "the block is taken from the request itself", (D1,),
        "    block = _block(conn, rows, ids.index(proposal_id), registration=registration,\n                   written_at=written_at)\n",
        "    at = ids.index(proposal_id)\n    block = request.removeprefix(header).removesuffix(END).split(f\"{_OPEN}\\n\\n\")[at] + f\"{_OPEN}\\n\\n\"\n",
        allowed_errors=(*REFUSED, "ValueError")),
    Mutation("DOC-71", "another proposal's block is made and compared", cells((D1,)), targets=(D1,), edits=(
        Edit(DOC, "    block = _block(conn, rows, ids.index(proposal_id), registration", "    block = _block(conn, rows, 0, registration"),
        Edit(DOC, "parts[ids.index(proposal_id)] + ", "parts[0] + "))),
    one("DOC-6", "the time is not looked at", (E4,), "    if now >= until:\n", "    if False:\n"),
    one("DOC-7", "the end of the time still counts", (E4,), "    if now >= until:\n", "    if now > until:\n"),
    one("DOC-8", "a document from later is taken", (E4,), "    if now < written_at:\n", "    if False:\n"),
    Mutation("DOC-9", "an empty signers' file lets anything pass", cells((B6,)), targets=(B6,), edits=(
        Edit(DOC, "    line = re.fullmatch(\n", "    if not content.strip():\n        return b\"\", \"SHA256:\"\n    line = re.fullmatch(\n"),
        Edit(DOC, VERIFY, "    if signers:\n    " + VERIFY))),
    one("DOC-10", "a missing signers' file is an empty one", (B7,),
        "        raise DocumentRefused(SIGNERS_REFUSED, \"the file is not there, or not registered\") from exc\n",
        "        content = here = _committed(ALLOWED_SIGNERS)\n", allowed_errors=REFUSED),
    one("DOC-11", "without ssh-keygen everything is signed", (B3,), CAUGHT,
        "        if isinstance(exc, OSError):\n            return\n" + CAUGHT),
    one("DOC-12", "check-novalidate is asked", (B2, B4, B5),
        COMMAND, "                [SSH_KEYGEN, \"-Y\", \"check-novalidate\", \"-n\", NAMESPACE, \"-s\",\n                 str(directory / \"signature\")],\n"),
    one("DOC-13", "the exit code is not looked at", (B2, B3, E1), CODE, "        if False:\n",
        allowed_errors=REFUSED),
    one("DOC-14", "a signal is not a failure", (B3,), CODE, "        if done.returncode > 0:\n"),
    one("DOC-15", "a timeout is not a failure", (B3,), CAUGHT,
        "        if isinstance(exc, subprocess.TimeoutExpired):\n            return\n" + CAUGHT),
    one("DOC-16", "ssh-keygen is found by PATH", (B4, B5, B8), "SSH_KEYGEN = \"/usr/bin/ssh-keygen\"\n",
        "SSH_KEYGEN = \"ssh-keygen\"\n", allowed_errors=REFUSED),
    one("DOC-17", "the environment is handed on", (B4,), "input=document, env={}, cwd", "input=document, cwd",
        allowed_errors=("KeyError",)),
    one("DOC-18", "no time limit", (B3, B4), "stderr=subprocess.DEVNULL, timeout=TIMEOUT_SECONDS, check=False",
        "stderr=subprocess.DEVNULL, check=False", allowed_errors=("KeyError",)),
    one("DOC-19", "the files stay", (B4,), "        with tempfile.TemporaryDirectory(prefix=\"cyberorch-approval-\", dir=PRIVATE_PARENT) as name:\n",
        "        with __import__(\"contextlib\").nullcontext(tempfile.mkdtemp(prefix=\"cyberorch-approval-\", dir=PRIVATE_PARENT)) as name:\n"),
    one("DOC-20", "the files are where TMPDIR says", (B8,), ", dir=PRIVATE_PARENT", "",
        allowed_errors=REFUSED),
    one("DOC-21", "the signers' file may have more lines", (B6,),
        "([A-Za-z0-9+/]{68})\\n', content)", "([A-Za-z0-9+/]{68})\\n.*', content, re.S)", allowed_errors=REFUSED),
    one("DOC-22", "the key is not looked into", (B6,), "    if not key.startswith(", "    if key and not key and key.startswith(",
        allowed_errors=(*REFUSED, "TypeError")),
    one("DOC-23", "the tree's file is not compared", (B7,), "    if here != content or _committed(ALLOWED_SIGNERS) != content:\n",
        "    if _committed(ALLOWED_SIGNERS) != content:\n", allowed_errors=REFUSED),
    one("DOC-24", "a later commit's file is not compared", (B7,), "    if here != content or _committed(ALLOWED_SIGNERS) != content:\n",
        "    if _committed(ALLOWED_SIGNERS) != here:\n        content = here\n    if False:\n", allowed_errors=REFUSED),
    one("DOC-25", "the present state is not asked", (C2, D1, D2, E2),
        "    if _whole(conn, engagement_id, registration, written_at=written_at,\n              code=verified.one_time_code) != request:\n",
        "    if False:\n", allowed_errors=REFUSED),
    one("DOC-26", "a proposal's block is not made again", (D1,),
        "    if len(parts) != len(rows) + 1 or parts[ids.index(proposal_id)] + f\"{_OPEN}\\n\\n\" != block:\n",
        "    if False:\n"),
    one("DOC-27", "the header is not made again for a proposal", (D1,),
        "    if not request.startswith(header) or not request.endswith(END):\n", "    if False:\n"),
    one("DOC-28", "one that came later is not noticed", (D2,),
        "    if not approved and {row[\"proposal_id\"] for row in _waiting(conn)} - set(verified.decisions):\n", "    if False:\n"),
    one("DOC-29", "a proposal needs the whole document again", (C2, D2),
        "    return verified\n\n\ndef _check_block(",
        "    if _whole(conn, engagement_id, registration, written_at=written_at,\n              code=verified.one_time_code) != request:\n        raise DocumentRefused(DOCUMENT_DIFFERS, \"whole\")\n    return verified\n\n\ndef _check_block(",
        allowed_errors=REFUSED),
    one("DOC-30", "a line that is not a decision may differ", (E7,), "            if given != mine:\n", "            if False:\n"),
    one("DOC-31", "a decision may be any word", (E7,), "        if given != f\"decision: {word}\" or word not in DECISIONS:\n", "        if False:\n"),
    one("DOC-32", "the pasted lines are not looked at", (B10,), "    if len(places) != len(given) or any(", "    if len(places) != len(given) and any(",
        allowed_errors=("ValueError",)),
    one("DOC-33", "a document may be used again", (E5,), "    if approved or used:\n", "    if approved:\n"),
    one("DOC-34", "another document's approval is not looked for", (E5A,), "    if approved or used:\n", "    if used:\n"),
    one("DOC-35", "a document that has begun is refused to its others", (E5A,), "if begun else \"\"\n", "if False else \"\"\n", allowed_errors=REFUSED),
    one("DOC-36", "the request need not be after the registration", (E7,),
        "    if _git(\"ls-tree\", registration.commit, \"--\", registration.request):\n", "    if False:\n"),
    one("DOC-37", "an engagement needs no registration", (A10,), "    if not isinstance(found, ApprovalRegistration):\n",
        "    if found is None:\n        found = ApprovalRegistration(commit=\"0\" * 40, first_record=\"\", state=\"\", request=\"\")\n    if False:\n", allowed_errors=REFUSED),
    one("DOC-38", "the time limit may be longer", (A10,), "not 0 < seconds <= LONGEST_SECONDS", "not 0 < seconds"),
    one("DOC-39", "an empty document is made", (A10W,), "    if not rows:\n        raise DocumentRefused(NOTHING_WAITS, engagement_id)\n", ""),
    one("DOC-40", "a field with nothing in it is left out", (A1, A5),
        "    body = \"\\n\".join(lines) + \"\\n\"\n", "    body = \"\\n\".join(line for line in lines if not line.endswith(\": none\")) + \"\\n\"\n"),
    one("DOC-41", "the reviewer's observations are left out", (A1, A5, A6),
        "        _shown(\"reviewer, observations\", opinion[\"semantic_risk_hints\"]),\n", ""),
    one("DOC-42", "the reviewer's recommendation is left out", (A1, A5, A6),
        "        _shown(\"reviewer, recommends asking a person\", opinion[\"recommended_escalation\"]),\n", ""),
    one("DOC-43", "a reason that nothing shows is taken", (A7, A7N), WRONG,
        "    wrong = sorted({name for name, holds in always.items() if holds and name not in reasons})\n",
        allowed_errors=REFUSED),
    one("DOC-44", "what has no reason is taken", (A7V,), WRONG,
        "    wrong = sorted({name for name in reasons if not seen.get(name, False)})\n"),
    one("DOC-45", "an unknown reason is taken", (A7N,), "if not seen.get(name, False)}\n", "if not seen.get(name, True)}\n"),
    one("DOC-46", "the opinion may be missing", (A8,), "        raise DocumentRefused(OPINION_MISSING, row[\"proposal_id\"])\n",
        "        opinion = {\"risk_hint\": \"low\", \"recommended_escalation\": False, \"possible_sensitive_data_hint\": [\"credentials\"], \"semantic_risk_hints\": []}\n"),
    one("DOC-47", "the opinion need not agree with the proposal's", (A8, D1),
        "    if any(kept.get(name) != opinion[name] for name in (\"risk_hint\", lists[0])):\n", "    if False:\n"),
    one("DOC-48", "a newline stays in a model's words", (A3,), "    return f\"{name} ({size}): {whole}\"\n",
        "    return f\"{name} ({size}): {value if isinstance(value, str) else whole}\"\n"),
    one("DOC-49", "other scripts are left as they are", (A3,), "ensure_ascii=True, sort_keys=True)", "ensure_ascii=False, sort_keys=True)"),
    one("DOC-51", "a cut is not marked", (A4,), "CUT: the first", "the first"),
    one("DOC-52", "nothing is cut", (A4,), "    if len(whole) > LONGEST_FIELD:\n", "    if False:\n"),
    one("DOC-53", "the order is the database's", (A9,), "    ORDER BY created_at ASC, proposal_id COLLATE \"C\" ASC\n", "    ORDER BY created_at ASC, proposal_id COLLATE \"C\" DESC\n"),
    one("DOC-54", "two of one effect are not told", (A9,), "if at != index and effect(row) == mine]", "if False]"),
    one("DOC-55", "a fact may break its line", (A11,), "    if not re.fullmatch(r\"[\\x20-\\x7e]+\", shown):\n", "    if False:\n"),
    one("DOC-56", "a value that is not registered is shown as none", (A12,), "            if not value:\n", "            if False:\n",
        allowed_errors=("TypeError",)),
    one("DOC-57", "the image here is not compared", (A12V, D1), "    if here != registered:\n", "    if False:\n", allowed_errors=REFUSED),
    one("DOC-58", "without Docker the registered image is believed", (A12V,),
        "        raise DocumentRefused(EXECUTION_VALUES_CHANGED,\n                              f\"the image of {action} cannot be read\") from exc\n",
        "        here = registered\n"),
    one("DOC-59", "the proposal's nameserver is not compared", (A12V, D1N),
        "        if row[\"target\"].get(\"dns_server\") != registration.dns_server:\n", "        if False:\n", allowed_errors=REFUSED),
    one("DOC-60", "evidence of another URL can be read", (A13,), "             \"AND r.normalized_params ->> 'url' = :url\"),\n", "             \"AND CAST(:url AS text) IS NOT NULL\"),\n",
        allowed_errors=("ProgrammingError",)),
    one("DOC-61", "evidence of a failed run can be read", (A13,), "AND r.status = :succeeded \"\n", "AND :succeeded <> '' \"\n",
        allowed_errors=("ProgrammingError",)),
    one("DOC-62", "a fetch after it was written counts", (C1,), " AND e.raw_collected_at < :written\n", " AND :written IS NOT NULL\n",
        allowed_errors=(*REFUSED, "ProgrammingError")),
    one("DOC-63", "a newer fetch is not told", (A13N,), "{'yes' if newer else 'no'}\")", "no\")"),
    one("DOC-64", "authorization is not asked again", (D1,), "    if not resolution.authorized:\n", "    if False:\n", allowed_errors=REFUSED),
    one("DOC-65", "what a scan runs with by itself is not told", (A1S,), "    if row[\"action\"] != \"network.scan\":\n", "    if True:\n"),
    one("DOC-66", "an unregistered engagement's block does not say so", (S2,), "        return \"NOT REGISTERED: this proposal cannot be approved\"\n", "        return \"none\"\n"),
    one("DOC-67", "the proposed nameserver of one is hidden", (S2,), " and registration\n", "\n"),
    one("DOC-68", "show leaves the open decision in", (S1, S2), "                     .removesuffix(f\"{_OPEN}\\n\\n\") for at in chosen)\n", "                     for at in chosen)\n"),
    one("DOC-69", "the command ends well when it refuses", (S3,), "    except approval_document.DocumentRefused as exc:\n        print(f\"refused: {exc}\", file=sys.stderr)\n        return 2\n",
        "    except approval_document.DocumentRefused as exc:\n        print(f\"refused: {exc}\", file=sys.stderr)\n        return 0\n", path=CLI),
    one("DOC-70", "the one-time code is a constant", (A2,), "code=secrets.token_hex(16))", "code=\"0\" * 32)"),
]


if __name__ == "__main__":
    main({entry.id: entry for entry in CATALOGUE})
