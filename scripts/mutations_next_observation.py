# ruff: noqa: E501  -- the edits quote source lines verbatim; they must match exactly
"""The mutations of an approved step's record holding back the next observation (D69-APPROVE, plan
items 312, 313), as runnable checks (``mutation_check.py``).

``python scripts/mutations_next_observation.py --list`` names them. The table they are held against
is the pre-registered block of ``tests/test_next_observation.py``.
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from mutation_check import Edit, Mutation, main  # noqa: E402

TABLE, SHADOW = "tests/test_next_observation.py", "scripts/run_shadow.py"
N1, N2 = "test_N1_the_steps_record", "test_N2_the_confirmation_file"
N3, N4 = "test_N3_the_directory_of_the_requests", "test_N4_none_registered_two_directories_and_no_git"
N5 = "test_N5_the_next_observation_is_held_back"


def one(ident, summary, targets, old, new):
    return Mutation(ident, summary, tuple(f"{TABLE}::{name}" for name in targets),
                    edits=(Edit(SHADOW, old, new),), targets=targets)


EACH = """    for directory in sorted({Path(one.request).parent.as_posix()
                             for one in approval_registration.REGISTERED.values()}):
"""
CATALOGUE = [
    one("NXT-1", "the runner does not ask", (N5,), "    problems = step_record_problems(reg, repo=repo, git=git)               # 7a', plan item 312\n", "    problems = []\n"),
    one("NXT-2", "the step's record needs no confirmation", (N1, N2, N4, N5), "            records_dir=str(repo / directory), acks_dir=reg.acks_dir, registered_commit=reg.commit,\n            repo=repo, git=git)\n", "            records_dir=str(repo / directory), acks_dir=reg.acks_dir, registered_commit=\"\",\n            repo=repo, git=git)\n"),
    one("NXT-3", "only the first directory is asked", (N4,), EACH, EACH.replace("values()}):", "values()})[:1]:")),
    one("NXT-4", "the history of the requests' directory is not asked", (N3,), "        problems += record_history_problems(repo, directory, reg.commit, git)\n", ""),
    one("NXT-5", "a directory git ignores is a directory", (N3,), "        problems += records_dir_problems(repo=repo, records_dir=directory, git=git)\n", ""),
    one("NXT-6", "the confirmation is looked for beside the record", (N2,), "            records_dir=str(repo / directory), acks_dir=reg.acks_dir, registered_commit=reg.commit,\n", "            records_dir=str(repo / directory), acks_dir=directory, registered_commit=reg.commit,\n"),
]


if __name__ == "__main__":
    main({entry.id: entry for entry in CATALOGUE})
