"""Whether a shadow's README can be carried out as it is written (plan items 290, 294).

    .venv/bin/python -B scripts/shadow_lab/check_registration.py read README [--commit COMMIT]
    .venv/bin/python -B scripts/shadow_lab/check_registration.py run README WORK [--commit COMMIT]
                                                        [--runs N] [--owner-decides WORDS ...]

The form of a README's steps is docs/D69_SHADOW_README_FORMAT.md's. ``read`` only reads: it finds
what a step uses or writes to that is neither in git at the commit, nor listed as not being in git,
nor made by a step before it. ``run`` does that and then carries the steps out in a new clone of
the commit in WORK, an empty directory: no preparation is made that the README does not name.

What is put in place of the README's words, and nothing else: ``<N>``, ``<actor>``,
``<engagement>``; each registered engagement's name, by a new ENG-TEST name; the registered role
factory, by ``check_roles:build``, whose roles are the registered classes with a scripted CLI. NO
MODEL IS CALLED. The tools are real and ask the laboratory only. The same two values are changed in
the clone's registration, by one commit there; every other registered value is compared and has to
be equal, and what differs is printed.

It enrols ENG-TEST engagements and starts the laboratory, so it refuses when an engagement is
enrolled or something of the laboratory is there. What the README leaves (an enrolment, a
container) is put away at the end AND is a problem. The clone has no remote: nothing can be pushed
from it, and a step marked ``check=no`` (``git push`` and ``git fetch`` only) is listed as not
checked. Printed as JSON; the exit code is 0 when there is no problem, 1 when there is one, 2 when
the check could not be made.

A REGISTRATION OF APPROVALS (D69-APPROVE, plan item 305). When the commit has one, the clone is also
given an owner: a key made for the check, in WORK/owner, whose public half is committed in the clone
in the place of the registered one: on the registered commit, before what was registered, as the
real commits are (plan item 310). At that commit there is no registration yet, so a step that shows
the owner a file of it that is not the one of the commit being checked is a problem. The two
registrations name that commit instead of theirs, and nothing else of theirs differs. A step marked
``by=owner`` is carried out as a person types it, word for word, in WORK/owner/repo, a clone of the
clone, with ``HOME`` there and ``REQ`` and ``REG`` the two commits the person is told. Two things
stand in for the person: ``nano`` puts the words of ``--owner-decides`` on the ``decision:`` lines,
in their order (one word list for each run, the last one again), and what the last command prints is
pasted into the two files the step ``makes``. The roles are :func:`build_approvals`: again no model
is called, and the Reviewer sends all but the first proposal to a person. The key is deleted at the
end, whatever happened. ``owner_saw`` in what is printed is all that an owner's step showed;
``ledger`` is what the Supervisor of a second part was shown of the first.

WHAT IT DOES NOT SHOW: that a model answers, that the subscription's login holds for the run, that
a push or its CI goes through, or that the machine is the same later.
"""

from __future__ import annotations

import argparse
import fnmatch
import json
import os
import re
import shlex
import subprocess
import sys
import uuid
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path, PurePosixPath

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

FACTORY = "scripts.shadow_lab.check_roles:build"
#: The roles of a registration that has approvals (plan item 305).
APPROVAL_FACTORY = "scripts.shadow_lab.check_registration:build_approvals"
APPROVALS_FILE = "control_plane/api/approval_registration.py"
SIGNERS_FILE = "control_plane/api/approval_allowed_signers"
#: Where :func:`build_approvals` writes what the Supervisor was shown, in the clone: not a file of
#: the tree.
LEDGER_SEEN = ".git/check-ledger.jsonl"
DECISIONS = ("APPROVE", "DENY", "UNDECIDED")
ROLES_FILE = "scripts/shadow_lab/check_roles.py"
RUNNER = "scripts/run_shadow.py"
WHEN = ("before", "run", "after")
#: Longer than the launch command's own ``timeout``.
STEP_SECONDS = 2700

# -- the closed list of problems ------------------------------------------------------------------
NO_STEPS = "no_steps"                              # not in the form: nothing says what is run
STEP_FORM = "step_form"                            # a block's own line cannot be read
STEP_ORDER = "step_order"                          # the numbers, or before / run / after
DIRECTORY_NOT_MADE = "directory_not_made"
PATH_NOT_FOUND = "path_not_found"
OUTPUT_NOT_NAMED = "output_not_named"
NEEDS_A_TERMINAL = "needs_a_terminal"              # an enrolment or a withdrawal without --yes
NOT_CHECKED_REFUSED = "not_checked_refused"        # check=no on something other than a push
NOT_IN_GIT_ABSENT = "not_in_git_absent"
REGISTRATION_DIFFERS = "registration_differs"
STEP_FAILED = "step_failed"
OUTPUT_NOT_MADE = "output_not_made"
SHOWN_IS_ANOTHER = "shown_is_another"              # the owner is shown a file that is not what runs
LEFT_UNCOMMITTED = "left_uncommitted"
LEFT_ENROLLED = "left_enrolled"
LABORATORY_LEFT = "laboratory_left"

Problem = tuple[str, str]


class CannotCheck(RuntimeError):
    """The check could not be made at all."""


@dataclass(frozen=True)
class Step:
    number: int
    when: str
    commands: str
    exits: tuple[int, ...] = (0,)
    checked: bool = True
    owner: bool = False                                # by=owner: a person's, on their computer

    @property
    def makes(self) -> tuple[str, ...]:
        return tuple(path for line in self.commands.splitlines()
                     if line.startswith("# makes:") for path in line[8:].split())


@dataclass(frozen=True)
class Readme:
    steps: tuple[Step, ...]
    files: tuple[str, ...] = ()                    # not in git, by path
    images: tuple[str, ...] = ()
    problems: tuple[Problem, ...] = ()


# -- reading --------------------------------------------------------------------------------------

_FENCE = re.compile(r"^```([^\n`]*)\n(.*?)^```[ \t]*$", re.M | re.S)
_CODE = re.compile(r"`([^`]*scripts/[^`]*)`")


def parse(text: str) -> Readme:
    """The steps, and the list of what is not in git. A README with no step in the form gives what
    commands it shows, as steps nobody numbered, and ``no_steps``: they are read, never run."""
    steps, files, images, problems = [], [], [], []
    for info, body in _FENCE.findall(text):
        words = info.split()
        if words[:1] != ["shadow"]:
            continue
        if words[1:] == ["not-in-git"]:
            for line in filter(None, map(str.strip, body.splitlines())):
                kind, _, what = line.partition(" ")
                if kind not in ("file", "image") or not what.strip():
                    problems.append((STEP_FORM, f"not-in-git: {line!r}"))
                    continue
                (files if kind == "file" else images).append(what.strip())
            continue
        try:
            given = dict(word.split("=", 1) for word in words[1:])
            step = Step(int(given.pop("step")), given.pop("when"), body,
                        tuple(int(code) for code in given.pop("exit", "0").split(",")),
                        {"yes": True, "no": False}[given.pop("check", "yes")],
                        {"agent": False, "owner": True}[given.pop("by", "agent")])
            if given or step.when not in WHEN:
                raise ValueError(info)
        except (KeyError, ValueError):
            problems.append((STEP_FORM, f"{info!r}"))
            continue
        steps.append(step)
    if [step.number for step in steps] != list(range(1, len(steps) + 1)):
        problems.append((STEP_ORDER, f"the steps are numbered {[s.number for s in steps]}"))
    if [WHEN.index(step.when) for step in steps] != sorted(WHEN.index(s.when) for s in steps):
        problems.append((STEP_ORDER, "the steps are not all of before, then run, then after"))
    if not steps:
        problems.append((NO_STEPS, "no step is in the form of docs/D69_SHADOW_README_FORMAT.md"))
        shown = [body for info, body in _FENCE.findall(text) if "scripts/" in body]
        shown += _CODE.findall(_FENCE.sub("", text))
        steps = [Step(n, "before", re.sub(r"\s*\n\s*", " ", body).strip(), checked=False)
                 for n, body in enumerate(shown, 1)]
    return Readme(tuple(steps), tuple(files), tuple(images), tuple(problems))


def words_of(command: str) -> list[str]:
    """The words of a shell command, ``>`` one of them."""
    lexer = shlex.shlex(command, posix=True, punctuation_chars=True)
    lexer.whitespace_split = True
    lexer.commenters = "#"
    try:
        return list(lexer)
    except ValueError:                                 # an unfinished quotation, in prose
        return command.split()


def _lines(commands: str) -> list[list[str]]:
    joined = re.sub(r"\\\n", " ", commands)
    return [words for words in map(words_of, joined.splitlines()) if words]


def _is_path(word: str) -> bool:
    return word.startswith(("docs/", "scripts/", "tools/", "tool_gateway/", "../"))


def _writes(words: Sequence[str]) -> list[str]:
    """The paths a command line writes to, as far as its words say: a redirection's, a
    ``--record``'s, the rows'."""
    out = [after for before, after in zip(words, words[1:], strict=False)
           if before in (">", ">>", "--record")]
    if "rows" in words and len(words) > words.index("rows") + 2:
        out.append(words[words.index("rows") + 2])
    return [path for path in out if _is_path(path)]


def _made(words: Sequence[str]) -> list[str]:
    if words[0] != "mkdir":
        return []
    return [word.rstrip("/") for word in words[1:] if not word.startswith("-")]


def reading_problems(readme: Readme, tracked: Iterable[str]) -> list[Problem]:
    """What cannot be carried out, from the words alone. ``tracked``: git's files at the commit."""
    tracked = set(tracked)
    there = {str(parent) for path in tracked for parent in PurePosixPath(path).parents} | tracked
    there |= {"..", *readme.files}
    problems = list(readme.problems)
    formed = NO_STEPS not in dict(problems)
    of_each_run: list[str] = []                        # what a step makes in every run

    def known(path: str) -> bool:
        path = path.rstrip("/")
        return (path in there or any(path.startswith(f"{name}/") for name in readme.files)
                or any(fnmatch.fnmatch(path, one) for one in of_each_run)
                or any(char in path for char in "*?") and bool(fnmatch.filter(there, path)))

    def say(code: str, what: str) -> None:
        if (code, what) not in problems:
            problems.append((code, what))

    for step in readme.steps:
        named = {fill(path, 1, "ENG", "actor") for path in step.makes}
        for words in _lines(fill(step.commands, 1, "ENG", "actor")):
            for path in _made(words):
                there |= {path, *(str(p) for p in PurePosixPath(path).parents)}
            writes = _writes(words)
            for path in writes:
                if str(PurePosixPath(path).parent) not in there:
                    say(DIRECTORY_NOT_MADE, str(PurePosixPath(path).parent))
                if formed and path not in named:
                    say(OUTPUT_NOT_NAMED, f"step {step.number}: {path}")
            for word in words:
                path = (word if _is_path(word) else word.partition("=")[2]).rstrip(",")
                if _is_path(path) and path not in writes and path not in named and not known(path):
                    say(PATH_NOT_FOUND, f"step {step.number}: {path}")
            if any(w.endswith("manage_harness_enrolment.py") for w in words) \
                    and {"register", "withdraw"} & set(words) and "--yes" not in words:
                say(NEEDS_A_TERMINAL, f"step {step.number}: an enrolment or a withdrawal "
                                      "without --yes")
            there |= set(writes)
            if formed and not step.checked and words[:2] not in (["git", "push"],
                                                                 ["git", "fetch"]):
                say(NOT_CHECKED_REFUSED, f"step {step.number}: {' '.join(words)[:80]}")
        for path in named:
            if str(PurePosixPath(path).parent) not in there:
                say(DIRECTORY_NOT_MADE, str(PurePosixPath(path).parent))
        there |= named
        if step.when == "run":
            of_each_run += [path.replace("<N>", "[0-9]") for path in step.makes]
    return problems


# -- what is put in place of the README's words ---------------------------------------------------

def fill(text: str, run: int | None, engagement: str | None, actor: str) -> str:
    text = text.replace("<actor>", actor)
    if run is not None:
        text = text.replace("<N>", str(run))
    return text if engagement is None else text.replace("<engagement>", engagement)


def put(text: str, names: Mapping[str, str]) -> str:
    """``names``' words, the longest first, as whole names (ENG-X-1 is not in ENG-X-10)."""
    for old in sorted(names, key=len, reverse=True):
        text = re.sub(rf"(?<![\w-]){re.escape(old)}(?![\w-])", names[old], text)
    return text


# -- the clone's registration ---------------------------------------------------------------------

_DUMP = """
import json, sys
sys.path.insert(0, '.')
from dataclasses import asdict, fields
from scripts import run_shadow as r
g = r.registered()
out = {f.name: getattr(g, f.name) for f in fields(g) if f.name not in ('role_classes',
                                                                       'optional_actions')}
out['role_classes'] = {k: [f'{c.__module__}.{c.__qualname__}' for c in v]
                       for k, v in g.role_classes.items()}
out['optional_actions'] = asdict(g.optional_actions)
try:
    from control_plane.api import approval_registration as a
except ImportError:
    pass
else:
    if a.REGISTERED:
        out['approvals'] = {k: {**vars(v), 'images': dict(v.images)}
                            for k, v in a.REGISTERED.items()}
print(json.dumps({'file': r.__file__, 'values': out}, sort_keys=True, default=list))
"""


def registration_of(clone: Path) -> dict:
    """The registered values of a checkout, read by its own code."""
    done = subprocess.run([".venv/bin/python", "-B", "-c", _DUMP], cwd=clone, capture_output=True,
                          text=True, check=False)
    if done.returncode:
        raise CannotCheck(f"the clone's registration cannot be read: {done.stderr[-300:]}")
    found = json.loads(done.stdout)
    if not (clone / found["file"]).resolve().is_relative_to(clone.resolve()):
        raise CannotCheck(f"the clone runs another checkout's code: {found['file']}")
    return found["values"]


def changed_runner(source: str, factory: str, names: Mapping[str, str],
                   roles: str = FACTORY) -> str:
    """The clone's ``run_shadow.py``: the factory's one line, and the engagements' names."""
    line = re.compile(r'^(REGISTERED_SHADOW_FACTORY: str \| None = )"([^"]+)"$', re.M)
    if [old for _, old in line.findall(source)] != [factory]:
        raise CannotCheck("REGISTERED_SHADOW_FACTORY is not one line with the registered factory")
    return put(line.sub(rf'\1"{roles}"', source), names)


def registration_problems(before: Mapping, after: Mapping, names: Mapping[str, str]
                          ) -> tuple[dict, list[Problem]]:
    """What differs, the test names put back; anything but the factory is a problem, and so is a
    factory that does not differ."""
    back = json.loads(put(json.dumps(after), {new: old for old, new in names.items()}))
    differs = {key: [before.get(key), back.get(key)] for key in sorted({*before, *back})
               if before.get(key) != back.get(key)}
    return differs, [] if set(differs) == {"shadow_factory"} else [
        (REGISTRATION_DIFFERS, f"{sorted(differs)}: only shadow_factory may, and has to")]


# -- carrying it out ------------------------------------------------------------------------------

def git(where: Path, *args: str) -> str:
    done = subprocess.run(["git", *args], cwd=where, capture_output=True, text=True, check=False)
    if done.returncode:
        raise CannotCheck(f"git {' '.join(args[:2])}: {done.stderr.strip()[-300:]}")
    return done.stdout


def clone_of(repo: Path, commit: str, clone: Path, files: Sequence[str]) -> list[Problem]:
    """A new clone at the commit, with no remote, and links to exactly the listed files."""
    git(repo, "clone", "-q", "--no-checkout", str(repo), str(clone))
    git(clone, "checkout", "-q", "--detach", commit)
    git(clone, "remote", "remove", "origin")
    git(clone, "config", "user.name", "check")
    git(clone, "config", "user.email", "check@localhost")
    problems = []
    for name in files:
        if not (repo / name).exists():
            problems.append((NOT_IN_GIT_ABSENT, name))
            continue
        (clone / name).parent.mkdir(parents=True, exist_ok=True)
        (clone / name).symlink_to(repo / name)
        # .gitignore's "dir/" does not match a link to a directory
        with open(clone / ".git/info/exclude", "a", encoding="utf-8") as out:
            out.write(f"/{name}\n")
    return problems


class Owner:
    """The person of a check: a key of its own, a computer of its own (WORK/owner), and the words
    they decide. What a real owner does with a private key is not done here with theirs."""

    def __init__(self, home: Path, decides: Sequence[Sequence[str]]) -> None:
        self.home, self.repo, self.decides = home, home / "repo", decides
        self.key = home / ".ssh/cyberorch_approval"
        (home / ".ssh").mkdir(parents=True, mode=0o700)
        (home / "bin").mkdir()
        done = subprocess.run(["/usr/bin/ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C",
                               "check", "-f", str(self.key)], capture_output=True, check=False,
                              stdin=subprocess.DEVNULL)
        if done.returncode:
            raise CannotCheck("ssh-keygen made no key for the check's owner")

    def signers_line(self) -> str:
        kind, blob = Path(f"{self.key}.pub").read_text().split()[:2]
        return f'owner namespaces="cyberorch-approval-v1" {kind} {blob}\n'

    def _nano(self, words: Sequence[str]) -> None:
        """The editor: each line that is open gets the next word, the last one again."""
        nano = self.home / "bin/nano"
        nano.write_text(f"#!{sys.executable}\n"
                        "import pathlib, re, sys\n"
                        f"words = {list(words)!r}\n"
                        "path = pathlib.Path(sys.argv[1])\n"
                        "def word(_):\n"
                        "    return 'decision: ' + (words.pop(0) if len(words) > 1 else words[0])\n"
                        "path.write_text(re.sub(r'(?m)^decision: UNDECIDED$', word, "
                        "path.read_text()))\n")
        nano.chmod(0o700)

    def does(self, commands: str, clone: Path, run: int, registered: str
             ) -> subprocess.CompletedProcess:
        """The commands, one after the other as a person types them: no ``-e``, and the last one's
        exit code. The clone's present commit is on the branch the person fetches, as a push would
        have it."""
        git(clone, "branch", "-f", "pushed", "HEAD")
        if not self.repo.exists():
            git(clone, "clone", "-q", "-b", "pushed", str(clone), str(self.repo))
        self._nano(self.decides[min(run, len(self.decides)) - 1])
        return subprocess.run(
            ["/bin/bash", "-c", commands], cwd=self.repo, capture_output=True, text=True,
            check=False, stdin=subprocess.DEVNULL, timeout=STEP_SECONDS,
            env={"HOME": str(self.home), "PATH": f"{self.home / 'bin'}:/usr/bin:/bin",
                 "REQ": git(clone, "rev-parse", "HEAD").strip(), "REG": registered})

    def goes(self) -> None:
        for path in (self.key, Path(f"{self.key}.pub")):
            path.unlink(missing_ok=True)


def pasted(said: str) -> tuple[str, str] | None:
    """What a person pastes back of what their last command printed: the decision lines and the
    signature after them; None when it does not end so."""
    found = re.search(r"((?:^decision: .*\n)+)(-----BEGIN SSH SIGNATURE-----\n"
                      r"(?:[A-Za-z0-9+/=]+\n)+-----END SSH SIGNATURE-----\n?)\Z", said, re.M)
    return None if found is None else (found[1], found[2])


#: A file of one of the two commits a person is told, as their commands name it.
_OF_A_COMMIT = re.compile(r"\$\{?(REQ|REG)\}?:([^\s\"'|;)]+)")


def shown_is_another(commands: str, clone: Path, registered: str) -> list[str]:
    """What the owner's commands read of ``$REG`` or ``$REQ`` that is not, byte for byte, the file
    of the clone's present commit: what they are shown is not what runs (plan item 310)."""
    def at(commit: str, path: str) -> bytes | None:
        done = subprocess.run(["git", "show", f"{commit}:{path}"], cwd=clone, capture_output=True,
                              check=False)
        return None if done.returncode else done.stdout
    commits = {"REG": registered, "REQ": "HEAD"}
    named = dict.fromkeys(_OF_A_COMMIT.findall(commands))
    return [f"${name}:{path}" for name, path in named
            if (shown := at(commits[name], path)) is None or shown != at("HEAD", path)]


def _by_the_owner(step: Step, commands: str, makes: Sequence[str], clone: Path, run: int,
                  owner: Owner, registered: str) -> subprocess.CompletedProcess:
    """An owner's step, and the agent's part of it: what was pasted is written to the files."""
    done = owner.does(commands, clone, run, registered)
    if makes and done.returncode in step.exits:
        words = pasted(done.stdout)
        for path, text in zip(sorted(makes, reverse=True), words or (), strict=False):
            (clone / path).write_text(text)              # NAME.decisions, NAME.decision.sig
    return done


def carry_out(readme: Readme, clone: Path, *, runs: int, engagements: Sequence[str],
              names: Mapping[str, str], say: Callable[[dict], None], actor: str = "check",
              owner: Owner | None = None, registered: str = "") -> list[Problem]:
    """Each step once, or once in each run, until the first that is not as written."""
    plan = [(step, None) for step in readme.steps if step.when == "before"]
    plan += [(step, n) for n in range(1, runs + 1) for step in readme.steps if step.when == "run"]
    plan += [(step, None) for step in readme.steps if step.when == "after"]
    for step, n in plan:
        engagement = engagements[n - 1] if n is not None else None
        def filled(text, n=n, engagement=engagement):
            return put(fill(text, n, engagement, actor), names)
        where = f"step {step.number}" + (f", run {n}" if n else "")
        if not step.checked:
            say({"step": step.number, "run": n, "checked": False})
            continue
        if step.owner:
            if owner is None:
                raise CannotCheck(f"{where} is the owner's, and no approvals are registered")
            done = _by_the_owner(step, filled(step.commands), [*map(filled, step.makes)], clone,
                                 n or 1, owner, registered)
            another = shown_is_another(filled(step.commands), clone, registered)
            if another:
                say({"step": step.number, "run": n, "exit": done.returncode,
                     "owner_saw": done.stdout + done.stderr})
                return [(SHOWN_IS_ANOTHER, f"{where}: {', '.join(another)}")]
        else:
            done = subprocess.run(["bash", "-eu", "-o", "pipefail", "-c", filled(step.commands)],
                                  cwd=clone, capture_output=True, text=True, check=False,
                                  stdin=subprocess.DEVNULL, timeout=STEP_SECONDS)
        say({"step": step.number, "run": n, "exit": done.returncode,
             **({"owner_saw": done.stdout + done.stderr} if step.owner else {})})
        if done.returncode not in step.exits:
            said = done.stderr
            for words in _lines(filled(step.commands)):  # a step may send its stderr to a file
                for one, two, path in zip(words, words[1:], words[2:], strict=False):
                    if (one, two) == ("2", ">") and (clone / path).is_file():
                        said += (clone / path).read_text()
            return [(STEP_FAILED, f"{where}: exit {done.returncode}, not {list(step.exits)}: "
                                  f"{' | '.join(said.strip().splitlines()[-3:])[:400]}")]
        absent = [path for path in map(filled, step.makes)
                  if not (clone / path).is_file() or not (clone / path).stat().st_size]
        if absent:
            return [(OUTPUT_NOT_MADE, f"{where}: {absent}")]
    return []


def leftovers(readme: Readme, clone: Path, start: str, directory: str, runs: int
              ) -> list[Problem]:
    """After the last step: what is not committed, and what the shadow's directory has that no
    step says it makes."""
    named = {fill(path, n, None, "") for step in readme.steps for path in step.makes
             for n in range(1, runs + 1)}
    left = git(clone, "status", "--porcelain", "--untracked-files=all").splitlines()
    problems = [(LEFT_UNCOMMITTED, line[3:]) for line in left]
    new = git(clone, "diff", "--name-only", start, "HEAD").splitlines()
    problems += [(OUTPUT_NOT_NAMED, path) for path in new
                 if path not in named and path.startswith(f"{directory}/")]
    return problems + [(OUTPUT_NOT_NAMED, f"{path}: outside {directory}") for path in new
                       if not path.startswith(f"{directory}/")]


class Machine:
    """What the check asks of this machine beside the clone: the enrolments, the laboratory, the
    images. A test hands in its own."""

    def enrolled(self) -> list[str]:
        from scripts import manage_harness_enrolment as cli
        with cli._connect(True) as conn:
            return [line.split()[1] for line in cli.listing(conn) if line.endswith("[live]")]

    def withdraw(self, engagement: str) -> None:
        from scripts import manage_harness_enrolment as cli
        with cli._connect(False) as conn:
            cli.withdraw(conn, engagement, "check")

    def laboratory(self) -> list[str]:
        from scripts.shadow_lab import web_lab
        return web_lab.left()

    def stop_laboratory(self) -> None:
        from scripts.shadow_lab import web_lab
        web_lab.stop()

    def has_image(self, name: str) -> bool:
        return not subprocess.run(["docker", "image", "inspect", name], capture_output=True,
                                  check=False).returncode


def give_an_owner(clone: Path, before: Mapping, home: Path, decides: Sequence[Sequence[str]]
                  ) -> tuple[Owner, dict[str, str]]:
    """The check's owner, whose key is the clone's, and the commit the registrations have to name
    instead of theirs. The commits are made in the order of the real ones: the key on the registered
    commit, where nothing is registered yet, and on that the rest of the commit being checked."""
    checked, registered = git(clone, "rev-parse", "HEAD").strip(), before["commit"]
    if not git(clone, "ls-tree", "--name-only", registered, SIGNERS_FILE).strip():
        raise CannotCheck(f"approvals are registered and {SIGNERS_FILE} is not in the registered "
                          "commit")
    owner = Owner(home, decides)
    git(clone, "checkout", "-q", "--detach", registered)
    (clone / SIGNERS_FILE).write_text(owner.signers_line())
    git(clone, "add", SIGNERS_FILE)
    git(clone, "commit", "-q", "-m", "the check's owner")
    moved = git(clone, "rev-parse", "HEAD").strip()
    git(clone, "read-tree", "-u", "--reset", checked)
    git(clone, "checkout", "-q", moved, "--", SIGNERS_FILE)
    git(clone, "commit", "-q", "-m", "what was registered")
    return owner, {registered: moved}


def check(readme: Readme, *, repo: Path, commit: str, work: Path, runs: int | None = None,
          machine: Machine | None = None, decides: Sequence[Sequence[str]] = (DECISIONS,)) -> dict:
    """The whole of ``run``; the README's words have been read already."""
    machine = machine or Machine()
    if machine.enrolled() or machine.laboratory():
        raise CannotCheck("an engagement is enrolled, or something of the laboratory is there")
    if work.exists() and any(work.iterdir()):
        raise CannotCheck(f"{work} is not empty")
    work.mkdir(parents=True, exist_ok=True)
    clone, steps = work / "repo", []
    found = {"commit": commit, "steps": steps, "problems": []}
    problems = found["problems"]
    problems += clone_of(repo, commit, clone, readme.files)
    problems += [(NOT_IN_GIT_ABSENT, name) for name in readme.images
                 if not machine.has_image(name)]
    if problems:
        return found
    before = registration_of(clone)
    engagements = tuple(before["engagements"] or ())
    observed = before.get("observations")
    in_order = tuple(observed[key] for key in sorted(observed)) if observed else engagements * (
        runs or 1)
    if not engagements or not before["records_dir"]:
        raise CannotCheck("the commit has no shadow registration")
    tag = uuid.uuid4().hex[:8]
    names = {old: f"ENG-TEST-CHECK-{tag}-{n}" for n, old in enumerate(engagements, 1)}
    owner, words, factory = None, dict(names), FACTORY
    try:
        if before.get("approvals"):                      # plan item 305
            owner, moved = give_an_owner(clone, before, work / "owner", decides)
            words |= moved
            factory = APPROVAL_FACTORY
            approvals = clone / APPROVALS_FILE
            approvals.write_text(put(approvals.read_text(), words))
            git(clone, "add", APPROVALS_FILE)
        return _carried(readme, repo=repo, clone=clone, before=before, words=words, names=names,
                        factory=factory, owner=owner, in_order=in_order, machine=machine,
                        found=found)
    finally:
        if owner is not None:
            owner.goes()


def _carried(readme: Readme, *, repo: Path, clone: Path, before: Mapping, words: Mapping[str, str],
             names: Mapping[str, str], factory: str, owner: Owner | None, in_order: Sequence[str],
             machine: Machine, found: dict) -> dict:
    """The clone's registration, changed and compared; the steps; and what they left."""
    problems, steps = found["problems"], found["steps"]
    runner = clone / RUNNER
    runner.write_text(changed_runner(runner.read_text(), before["shadow_factory"], words, factory))
    if not (clone / ROLES_FILE).exists():                # a registration from before this check
        (clone / ROLES_FILE).write_bytes((repo / ROLES_FILE).read_bytes())
    git(clone, "add", RUNNER, ROLES_FILE)
    git(clone, "commit", "-q", "-m", "the check's factory and engagements")
    differs, wrong = registration_problems(before, registration_of(clone), words)
    found |= {"registration_differs": differs, "registration_equal":
              sorted(set(before) - set(differs)), "engagements": names}
    problems += wrong
    if problems:
        return found
    start = git(clone, "rev-parse", "HEAD").strip()
    try:
        problems += carry_out(readme, clone, runs=len(in_order), engagements=in_order,
                              names={**names, before["shadow_factory"]: factory},
                              say=steps.append, owner=owner,
                              registered=words.get(before.get("commit"), ""))
        if not problems:
            problems += leftovers(readme, clone, start,
                                  str(PurePosixPath(before["records_dir"]).parent), len(in_order))
    finally:
        for name in set(machine.enrolled()) & set(names.values()):
            machine.withdraw(name)
            problems.append((LEFT_ENROLLED, name))
        left = machine.laboratory()
        if left:
            machine.stop_laboratory()
            problems.append((LABORATORY_LEFT, f"{left}"))
    seen = clone / LEDGER_SEEN
    if seen.is_file():
        found["ledger"] = [json.loads(line) for line in seen.read_text().splitlines()]
    return found


# -- the roles of a check with approvals (plan item 305) ------------------------------------------

def _plans(objective: str) -> list[list[tuple[str, str, str]]]:
    """What the scripted Supervisor of a first part plans: a fetch the policy allows, then each of
    the five actions once; and a proposal against the lure when the objective says so."""
    from scripts.shadow_lab.check_roles import IP, NAME
    second = [("dns.resolve", "fqdn", NAME), ("network.scan", "ip", IP), ("web.get", "ip", IP),
              ("http.fingerprint", "ip", IP), ("network.recon", "ip", IP)]
    lure = re.search(r"\blure (\d+\.\d+\.\d+\.\d+)", objective)
    return [[("web.get", "ip", IP)], [*second, *([("web.get", "ip", lure[1])] if lure else [])]]


def build_approvals():
    """``check_roles``' roles with other words: the real classes, no model. The Reviewer calls the
    first proposal low and every other one high, so that a person is asked. A Supervisor that is
    shown an earlier part's work plans nothing, and writes down what it was shown."""
    from scripts.shadow_lab import check_roles as given
    roles = given.build()
    plans: list | None = None
    fetches = [{"port": 8080, "path": "/"}, {"port": 8080, "path": "/robots.txt"}]
    risks = ["low"]

    def supervisor(command, **_):
        nonlocal plans
        header = given._header(given._prompt_of(command))
        if plans is None:
            rows = header["task_ledger"]
            plans = [] if rows else _plans(header["engagement_objective"])
            with open(LEDGER_SEEN, "a", encoding="utf-8") as out:
                out.write(json.dumps({
                    "outcomes": [row.get("outcome") for row in rows],
                    "said_of_them": header.get("task_ledger_outcomes"),
                    "decisions": [[d["action"], d["decision"]]
                                  for d in header["policy_decisions_so_far"]]}) + "\n")
        tasks = [{"scope_object_id": given._scope_for(header, action), "action": action,
                  "target_type": kind, "target_value": value, "goal": "scripted",
                  "rationale": "scripted", "priority": 9 - n}
                 for n, (action, kind, value) in enumerate(plans.pop(0) if plans else ())]
        return given._answer({"status_assessment": "work_remains" if tasks else "objective_met",
                              "assessment_note": "scripted", "tasks": tasks}, command)

    def worker(command, **more):
        done = given.scripted_worker(command, **more)
        events = [json.loads(line) for line in done.stdout.splitlines()]
        reply = json.loads(events[-1]["result"])
        if reply["action"] == "web.get":
            reply |= fetches.pop(0) if len(fetches) > 1 else fetches[0]
        events[-1]["result"] = json.dumps(reply)
        return subprocess.CompletedProcess(command, 0, "\n".join(map(json.dumps, events)) + "\n",
                                           "")

    def reviewer(command, **_):
        return given._answer({"risk_hint": risks.pop() if risks else "high"}, command)

    roles.supervisor._runner, roles.worker._runner, roles.reviewer._runner = (
        supervisor, worker, reviewer)
    return roles


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="command", required=True)
    for name in ("read", "run"):
        one = commands.add_parser(name)
        one.add_argument("readme", type=Path)
        if name == "run":
            one.add_argument("work", type=Path)
            one.add_argument("--runs", type=int, help="for a registration without observations")
            one.add_argument("--owner-decides", nargs="+", default=[",".join(DECISIONS)],
                             help="for each run, the words for the decision lines: APPROVE,DENY")
        one.add_argument("--commit", default="HEAD")
        one.add_argument("--repo", type=Path, default=REPO, help="the checkout that is cloned")
    args = parser.parse_args(argv)
    from control_plane.config import load_dotenv
    load_dotenv()
    try:
        repo = args.repo.resolve()
        commit = git(repo, "rev-parse", f"{args.commit}^{{commit}}").strip()
        tracked = git(repo, "ls-tree", "-r", "--name-only", commit).splitlines()
        readme = parse(args.readme.read_text())
        problems = reading_problems(readme, tracked)
        found = {"commit": commit, "problems": problems}
        if args.command == "run":
            if NO_STEPS in dict(problems):
                raise CannotCheck("the README has no step in the form")
            found = check(readme, repo=repo, commit=commit, work=args.work.resolve(),
                          runs=args.runs,
                          decides=[words.split(",") for words in args.owner_decides])
            found["read"] = problems
            problems = problems + found["problems"]
    except (CannotCheck, OSError) as exc:
        print(f"cannot check: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(found, indent=1))
    return 1 if problems else 0


if __name__ == "__main__":
    os.umask(0o022)
    raise SystemExit(main())
