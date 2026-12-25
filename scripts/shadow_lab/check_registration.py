"""Whether a shadow's README can be carried out as it is written (plan items 290, 294).

    .venv/bin/python -B scripts/shadow_lab/check_registration.py read README [--commit COMMIT]
    .venv/bin/python -B scripts/shadow_lab/check_registration.py run README WORK [--commit COMMIT]
                                                                            [--runs N]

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
                        {"yes": True, "no": False}[given.pop("check", "yes")])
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


def changed_runner(source: str, factory: str, names: Mapping[str, str]) -> str:
    """The clone's ``run_shadow.py``: the factory's one line, and the engagements' names."""
    line = re.compile(r'^(REGISTERED_SHADOW_FACTORY: str \| None = )"([^"]+)"$', re.M)
    if [old for _, old in line.findall(source)] != [factory]:
        raise CannotCheck("REGISTERED_SHADOW_FACTORY is not one line with the registered factory")
    return put(line.sub(rf'\1"{FACTORY}"', source), names)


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


def carry_out(readme: Readme, clone: Path, *, runs: int, engagements: Sequence[str],
              names: Mapping[str, str], say: Callable[[dict], None], actor: str = "check"
              ) -> list[Problem]:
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
        done = subprocess.run(["bash", "-eu", "-o", "pipefail", "-c", filled(step.commands)],
                              cwd=clone, capture_output=True, text=True, check=False,
                              stdin=subprocess.DEVNULL, timeout=STEP_SECONDS)
        say({"step": step.number, "run": n, "exit": done.returncode})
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


def check(readme: Readme, *, repo: Path, commit: str, work: Path, runs: int | None = None,
          machine: Machine | None = None) -> dict:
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
    runner = clone / RUNNER
    runner.write_text(changed_runner(runner.read_text(), before["shadow_factory"], names))
    if not (clone / ROLES_FILE).exists():                # a registration from before this check
        (clone / ROLES_FILE).write_bytes((repo / ROLES_FILE).read_bytes())
    git(clone, "add", RUNNER, ROLES_FILE)
    git(clone, "commit", "-q", "-m", "the check's factory and engagements")
    differs, wrong = registration_problems(before, registration_of(clone), names)
    found |= {"registration_differs": differs, "registration_equal":
              sorted(set(before) - set(differs)), "engagements": names}
    problems += wrong
    if problems:
        return found
    start = git(clone, "rev-parse", "HEAD").strip()
    try:
        problems += carry_out(readme, clone, runs=len(in_order), engagements=in_order,
                              names={**names, before["shadow_factory"]: FACTORY},
                              say=steps.append)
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
    return found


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
                          runs=args.runs)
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
