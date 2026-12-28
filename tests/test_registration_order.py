"""``check_registration.py run`` makes its commits in the order of the real ones, so that it finds
an owner's command that shows what is not what runs (D69-APPROVE, plan item 309).

The seventh shadow's draft showed the owner ``$REG:control_plane/api/approval_registration.py``. At
the registered commit nothing is registered yet: that file has to name the commit's id and can only
be written after it. The check did not find it, because it put its key ON TOP of the registration.

The repository here is the small one of ``tests/test_approval_rounds.py``. No model, no container.
"""

from __future__ import annotations

import pytest

from tests import test_approval_rounds as rounds
from tests import test_shadow_registration_check as check_cells

# BEGIN PREREGISTERED
# Fixed before the change. The cells ask for what the change adds first (_new) and fail before it
# with that. The toy has three commits: the program; X, what is registered (the signers' file, an
# EMPTY registration of approvals and a file the next one takes away); and the registration, which
# names X. X' is the check's commit in X's place, HEAD what the README is carried out on.
#
# | id  | input                                              | expected                           |
# |-----|----------------------------------------------------|------------------------------------|
# | O1  | the toy, carried out                               | X' is on X; it differs from X in   |
# |     |                                                    | the signers' file only; at X' the  |
# |     |                                                    | registration is empty; X' is what  |
# |     |                                                    | both registrations name            |
# | O2  | the commit after X'                                | it is the registration's tree, but |
# |     |                                                    | for the signers' file; what it took|
# |     |                                                    | away is not there                  |
# | O3  | an owner's step that shows a file: each of SHOWN   | shown_is_another, naming it, and   |
# |     |                                                    | nothing after the step; or none    |
# | O4  | the signers' file is not in X, but in the commit   | CannotCheck; no key is made        |
# |     | after it                                           |                                    |
APPROVALS = "control_plane/api/approval_registration.py"
SIGNERS = "control_plane/api/approval_allowed_signers"
#: The command, and what is named when it is a problem. The first is the draft's own, as it was.
SHOWN = {
    "the registration at $REG": (f"git show $REG:{APPROVALS}", f"$REG:{APPROVALS}"),
    "its sha256": (f"git show $REG:{APPROVALS} | sha256sum", f"$REG:{APPROVALS}"),
    "with braces and quotes": (f'git show "${{REG}}:{APPROVALS}"', f"$REG:{APPROVALS}"),
    "a file of neither": ("git show $REQ:no/such/file | sha256sum", "$REQ:no/such/file"),
    "the registration at $REQ": (f"git show $REQ:{APPROVALS}", None),
    "the signers at $REG": (f"git show $REG:{SIGNERS} | cut -d' ' -f3,4", None),
}
# END PREREGISTERED

git = check_cells._git
EMPTY = "REGISTERED = {}\n"


def _new():
    check = rounds._check()
    assert hasattr(check, "SHOWN_IS_ANOTHER"), "not there before the change"
    return check


@pytest.fixture
def toy(tmp_path):
    _new()
    toy = rounds.signed_toy.__wrapped__(tmp_path)
    repo, old = toy.repo, toy.commit
    last = git(repo, "rev-parse", "HEAD").strip()
    git(repo, "checkout", "-q", "--detach", old)
    (repo / APPROVALS).write_text(EMPTY)
    (repo / "taken_away").write_text("x")
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "-m", "what is registered")
    toy.commit = git(repo, "rev-parse", "HEAD").strip()
    git(repo, "read-tree", "-u", "--reset", last)
    for name in ("scripts/run_shadow.py", APPROVALS):
        (repo / name).write_text((repo / name).read_text().replace(old, toy.commit))
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "-m", "the registration")
    toy.last = git(repo, "rev-parse", "HEAD").strip()
    return toy


def _differ(clone, one, other):
    return git(clone, "diff", "--name-only", one, other).split()


def test_O1_the_key_is_on_the_registered_commit(toy):
    assert toy.carried(toy.text)["problems"] == []
    clone = toy.work / "repo"
    moved = git(clone, "rev-list", "--reverse", "HEAD", "--not", toy.commit).split()[0]
    assert git(clone, "rev-parse", f"{moved}~1").strip() == toy.commit
    assert _differ(clone, toy.commit, moved) == [SIGNERS]
    assert git(clone, "show", f"{moved}:{APPROVALS}") == EMPTY
    for name in ("scripts/run_shadow.py", APPROVALS):
        now = git(clone, "show", f"HEAD:{name}")
        assert now.count(moved) == 1 and toy.commit not in now


def test_O2_what_was_registered_comes_after_it(toy):
    assert toy.carried(toy.text)["problems"] == []
    clone = toy.work / "repo"
    after = git(clone, "rev-list", "--reverse", "HEAD", "--not", toy.commit).split()[1]
    assert _differ(clone, toy.last, after) == [SIGNERS]
    assert not (clone / "taken_away").exists() and (toy.repo / APPROVALS).exists()


@pytest.mark.parametrize("what", SHOWN)
def test_O3_what_the_owner_is_shown_is_what_runs(what, toy):
    command, named = SHOWN[what]
    text = toy.text.replace("git fetch origin\n", f"git fetch origin\n{command}\n")
    assert text.count(command) == 1
    found = toy.carried(text)
    if named is None:
        assert found["problems"] == []
        (first, *_) = [step["owner_saw"] for step in found["steps"] if "owner_saw" in step]
        assert ("ENG-TEST-CHECK" in first) == (APPROVALS in command)
        return
    assert found["problems"] == [("shown_is_another", f"step 3, run 1: {named}")]
    assert found["steps"][-1]["step"] == 3
    assert rounds._keys_left(toy.work) == []


def test_O4_the_signers_come_with_the_registered_commit(toy):
    repo = toy.repo
    signers = (repo / SIGNERS).read_bytes()
    git(repo, "checkout", "-q", "--detach", f"{toy.commit}~1")
    git(repo, "rm", "-q", "-f", "--ignore-unmatch", SIGNERS)
    (repo / APPROVALS).parent.mkdir(parents=True, exist_ok=True)
    (repo / APPROVALS).write_text(EMPTY)
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "-m", "no signers")
    commit = git(repo, "rev-parse", "HEAD").strip()
    git(repo, "read-tree", "-u", "--reset", toy.last)
    for name in ("scripts/run_shadow.py", APPROVALS):
        (repo / name).write_text((repo / name).read_text().replace(toy.commit, commit))
    assert (repo / SIGNERS).read_bytes() == signers
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "-m", "the registration, and the signers")
    with pytest.raises(toy.check.CannotCheck, match="registered commit"):
        toy.carried(toy.text)
    assert not (toy.work / "owner").exists()
