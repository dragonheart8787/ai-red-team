# ruff: noqa: E501  -- the edits quote source lines verbatim; they must match exactly
"""The mutations of R40 (plan items 257-258), as runnable checks (see ``mutation_check.py``).

``python scripts/mutations_r40.py --list`` names them. The table that names R1-R6 is the
pre-registered block of ``tests/test_r40_scratch.py``; R7 was added with the by-name exclusions
(plan item 258). Each runs named cells only.

R7 can be shown valid only on a host whose stdlib holds a dangling sitecustomize.py or config-X.Y-*
link (Debian's /usr/bin/python3.12 does); whether CI's toolcache python does is not known.
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from mutation_check import Edit, Mutation, main  # noqa: E402

TABLE = "tests/test_r40_scratch.py"
HELPER = "tool_gateway/images/_python_scratch.sh"
PROXY = "tool_gateway/images/build_egress_proxy_image.sh"

S1_DEBIAN = "test_S1_no_host_package_state_reaches_the_staged_tree[debian]"
S1_TOOLCACHE = "test_S1_no_host_package_state_reaches_the_staged_tree[toolcache]"
S2 = "test_S2_two_host_package_states_stage_the_same_tree"
S3_CLEAN = "test_S3_the_check_passes_a_clean_staged_tree"
S3_LINKS = tuple(f"test_S3_the_check_fails_a_tree_that_is_not_clean[{o}]"
                 for o in ("dangling-link", "absolute-link-out", "relative-link-out"))
T1_PROXY = "test_T1_the_build_script_calls_the_check_before_tarring[build_egress_proxy_image.sh]"
I2_PROXY = "test_I2_the_images_interpreter_runs_no_site_hook[proxy]"

COPY = (
    '    mkdir -p "$STAGE/usr/lib/python$PYVER"\n'
    '    find "$PYLIB" -mindepth 1 -maxdepth 1 ! -name site-packages ! -name dist-packages \\\n'
    "        ! -name sitecustomize.py ! -name usercustomize.py ! -name 'config-*-*' \\\n"
    '        -exec cp -r {} "$STAGE/usr/lib/python$PYVER/" \\;\n'
)


def cells(*names: str) -> tuple[str, ...]:
    return tuple(f"{TABLE}::{name}" for name in names)


CATALOGUE = [
    Mutation("R40-R1", "the whole stdlib directory is copied again", cells(S1_DEBIAN, S1_TOOLCACHE, S2),
             edits=(Edit(HELPER, COPY, '    cp -r "$PYLIB" "$STAGE/usr/lib/python$PYVER"\n'),),
             targets=(S1_DEBIAN, S1_TOOLCACHE, S2)),
    Mutation("R40-R2", "dist-packages is no longer left out", cells(S1_DEBIAN, S2),
             edits=(Edit(HELPER, "! -name site-packages ! -name dist-packages \\\n",
                         "! -name site-packages \\\n"),),
             targets=(S1_DEBIAN, S2)),
    Mutation("R40-R3", "the .pth files are no longer deleted", cells(S1_TOOLCACHE, S2),
             edits=(Edit(HELPER, "    find \"$STAGE/usr/lib/python$PYVER\" -name '*.pth' -exec rm -f {} +\n", ""),),
             targets=(S1_TOOLCACHE, S2)),
    Mutation("R40-R4", "the proxy's build script no longer calls the check", cells(T1_PROXY),
             edits=(Edit(PROXY, "\nscratch_verify_clean\n", "\n"),),
             targets=(T1_PROXY,)),
    Mutation("R40-R5", "the check lets every link through", cells(*S3_LINKS),
             edits=(Edit(HELPER, "        if os.path.islink(path):\n", "        if False:\n"),),
             targets=S3_LINKS),
    Mutation("R40-R6", "the proxy's interpreter starts with site again", cells(I2_PROXY),
             edits=(Edit(PROXY, '["/usr/bin/python3", "-I", "-S", "-u", "/opt/egress_proxy.py"]',
                         '["/usr/bin/python3", "-I", "-u", "/opt/egress_proxy.py"]'),),
             targets=(I2_PROXY,)),
    Mutation("R40-R7", "sitecustomize.py, usercustomize.py and config-*-* are copied again", cells(S3_CLEAN),
             edits=(Edit(HELPER, "        ! -name sitecustomize.py ! -name usercustomize.py ! -name 'config-*-*' \\\n", ""),),
             targets=(S3_CLEAN,)),
]

if __name__ == "__main__":
    main({m.id: m for m in CATALOGUE})
