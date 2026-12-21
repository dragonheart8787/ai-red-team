# ruff: noqa: E501  -- the edits quote source lines verbatim; they must match exactly
"""The mutations of K2b2 (plan items 253-254), as runnable checks (see ``mutation_check.py``).

``python scripts/mutations_k2b2.py --list`` names them. The table that names them is the
pre-registered block of ``tests/test_k2b2_images.py``. Each runs named cells only: the K1 cells of
the images this container cannot build are red here before any mutation, and a mutation's baseline
must be green.
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from mutation_check import Edit, Mutation, main  # noqa: E402

TABLE = "tests/test_k2b2_images.py"
CAPS_TABLE = "tests/test_sandbox_output_cap.py"
PY_PINNED = "python:3.12-slim@sha256:d348349087e79cfc52b4a3eda389c62ff9cee8f71f01cafb9e0f4e3e7eb70c14"

B1_SEMGREP = "test_B1_a_build_scripts_base_default_is_pinned_by_digest[build_semgrep_image.sh]"
L2 = "test_L2_the_build_script_writes_the_version_it_copies"
K2 = "test_K2_web_target_is_excluded_and_says_why"
K4 = "test_K4_a_private_key_and_tokens_are_reported"
T1 = "test_T1_gitleaks_ends_the_run_itself_inside_the_budget"
J1 = "test_J1_web_render_is_a_json_tool"
C1_RENDER = "test_c1_each_adapter_declares_its_rows_caps[web.render]"
O1_RENDER = "test_o1_a_truncated_json_tool_is_failed_with_output_truncated[web.render]"


def cells(path: str, *names: str) -> tuple[str, ...]:
    return tuple(f"{path}::{name}" for name in names)


CATALOGUE = [
    Mutation("K2B2-G1", "semgrep's build script takes its base by tag again", cells(TABLE, B1_SEMGREP),
             edits=(Edit("tool_gateway/images/build_semgrep_image.sh",
                         f'BASE="${{BASE:-{PY_PINNED}}}"\n', 'BASE="${BASE:-python:3.12-slim}"\n'),),
             targets=(B1_SEMGREP,)),
    Mutation("K2B2-G2", "the nmap image's version label is written with a wrong value", cells(TABLE, L2),
             edits=(Edit("tool_gateway/images/build_nmap_image.sh",
                         '--change "LABEL cyberorch.nmap_version=$NMAP_VERSION"',
                         '--change "LABEL cyberorch.nmap_version=0.0-wrong"'),),
             targets=(L2,)),
    Mutation("K2B2-K1", "the secret patterns are emptied", cells(TABLE, K4),
             edits=(Edit(TABLE, "PATTERNS = {\n", "PATTERNS = {} and {\n"),),
             targets=(K4,)),
    # The adapter's own --timeout is pinned by T1's first assertion (on build_plan), so removing it
    # there stops the cell before the run. This one leaves the plan alone and drops the flag and
    # its value on the way into the container: the run itself is what must turn T1 red.
    Mutation("K2B2-T1", "gitleaks's --timeout never reaches the container", cells(TABLE, T1),
             edits=(Edit("control_plane/orchestrator/dispatch.py",
                         "                command=plan.command, network_allowlist=NO_EGRESS_ALLOWLIST,\n",
                         "                command=[a for i, a in enumerate(plan.command) if \"--timeout\" not in plan.command[max(i - 1, 0):i + 1]], network_allowlist=NO_EGRESS_ALLOWLIST,\n"),),
             targets=(T1,)),
    Mutation("K2B2-X1", "nmap's image is quietly dropped from the scan", cells(TABLE, K2),
             edits=(Edit(TABLE, 'SCANNED = ("cyberorch/nmap:local", "cyberorch/egress-proxy:local",',
                         'SCANNED = ("cyberorch/egress-proxy:local",'),),
             targets=(K2,)),
    Mutation("K2B2-J1", "web.render is a text tool again", cells(TABLE, J1) + cells(CAPS_TABLE, C1_RENDER, O1_RENDER),
             edits=(Edit("tool_gateway/adapters/browser.py", "JSON_OUTPUT = True\n", "JSON_OUTPUT = False\n"),),
             targets=(J1, C1_RENDER, O1_RENDER)),
]

if __name__ == "__main__":
    main({m.id: m for m in CATALOGUE})
