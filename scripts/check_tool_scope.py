"""Is a change "tool-only"? The owner's local rule of 2026-12-21 (plan item 249), point 2.

Option 3 of that rule lets a commit that touches only a tool -- an adapter, its image, its own
tests and its documents -- be checked locally by the tool's tests, the conformance suite, the
directly affected structure tests and the collect-only three numbers, with the full suite left to
CI. Every other commit runs the full suite locally. This script draws the line, and draws it
fail-closed: a path is in the tool scope only when an entry of ``ALLOW`` names it and no entry of
``DENY`` does; anything this script cannot read, or does not recognise, is out of scope.

What is read: the committed difference from ``--base`` to ``HEAD``, the staged and the unstaged
difference, and the untracked files -- so nothing on the disk escapes the check. A rename or a copy
is judged by both of its paths. A deleted test file is out of scope (the rule's point 4: a test is
never deleted to make a change pass). An empty difference is out of scope too: there is nothing
to call tool-only.

The two lists are written here, and nowhere else, on purpose: this file is itself in ``DENY``, so
changing the lists is a change that sends its own commit to the full run (the rule's point 2).

Output, first line exactly one of::

    工具範圍內，可走選 3
    超出，退回全量

followed, when out of scope, by one line per offending path: its status, the path, and why.
Exit 0 in scope, 1 out of scope (an error included).
"""

from __future__ import annotations

import argparse
import fnmatch
import posixpath
import subprocess
import sys
from collections.abc import Iterable, Sequence
from dataclasses import dataclass

IN_SCOPE = "工具範圍內，可走選 3"
OUT_OF_SCOPE = "超出，退回全量"

#: Checked first: a path any of these names is out of scope, whatever ``ALLOW`` says. ``*`` matches
#: within one path component, ``**`` as the last component matches everything below.
DENY: tuple[str, ...] = (
    "agents/**",
    "harness/**",
    "control_plane/**",
    "policy_tests/**",
    "db/**",
    ".github/**",
    "tool_gateway/sandbox.py",
    "tool_gateway/registry.py",
    "tool_gateway/deadline_helper.py",
    "tool_gateway/adapters/nmap.py",
    "tool_gateway/adapters/__init__.py",
    "tool_gateway/images/build_nmap_image.sh",
    "tool_gateway/images/build_egress_proxy_image.sh",
    "tool_gateway/images/build_web_target_image.sh",
    "scripts/run_shadow.py",
    "scripts/run_harness.py",
    "scripts/shadow_lab/**",
    "scripts/mutations_*.py",
    "scripts/mutation_check.py",
    "scripts/check_tool_scope.py",
    "docs/*_RECORDS/**",
    "docs/D68_DP15_RECORD_MODE/**",
    "docs/D69_OBS/**",
    "tests/conftest.py",
    "tests/adapter_kit.py",
    "tests/test_adapter_contract.py",
    "tests/test_tool_conformance.py",
    "tests/test_tool_scope_check.py",
    "tests/test_shadow_*",
    "tests/test_harness_*",
    "tests/test_d69_*",
)

#: A path in scope must match one of these (and no ``DENY`` entry). The second element is the
#: statuses it is allowed with: an existing ADR may be read by a test, so only a new one is in.
ALLOW: tuple[tuple[str, str], ...] = (
    ("tool_gateway/adapters/*.py", "AMRC"),
    ("tool_gateway/images/*.Dockerfile", "AMRC"),
    ("tool_gateway/images/build_*_image.sh", "AMRC"),
    ("tests/test_*_adapter.py", "AMRC"),
    ("tests/test_*_onboarding.py", "AMRC"),
    ("tests/tool_rows.py", "AMRC"),
    ("tests/fixtures/tools/**", "AMRC"),
    ("docs/tools/*.md", "AMRC"),
    ("docs/ADR_*.md", "A"),
    ("docs/D69_IMPLEMENTATION_PLAN.md", "AM"),
)

_KNOWN_STATUSES = "AMDRC"


class ScopeError(Exception):
    """The difference could not be read; the answer is then out of scope."""


@dataclass(frozen=True)
class Entry:
    status: str          # one letter of _KNOWN_STATUSES, or what git printed when it is not one
    paths: tuple[str, ...]


@dataclass(frozen=True)
class Problem:
    status: str
    path: str
    reason: str


def match(path: str, pattern: str) -> bool:
    """``pattern`` against ``path`` component by component; ``**`` last matches the rest."""
    p_parts, g_parts = path.split("/"), pattern.split("/")
    if g_parts[-1] == "**":
        head = g_parts[:-1]
        return len(p_parts) > len(head) and all(
            fnmatch.fnmatchcase(p, g) for p, g in zip(p_parts, head, strict=False))
    return len(p_parts) == len(g_parts) and all(
        fnmatch.fnmatchcase(p, g) for p, g in zip(p_parts, g_parts, strict=True))


def parse_name_status(text: str) -> list[Entry]:
    """``git diff --name-status -M`` output to entries; a line that does not parse is kept as an
    entry with an unknown status, so that it is reported rather than dropped."""
    entries = []
    for line in text.splitlines():
        if not line.strip():
            continue
        fields = line.split("\t")
        letter = fields[0][:1]
        entries.append(Entry(letter if letter in _KNOWN_STATUSES else fields[0],
                             tuple(fields[1:]) or ("",)))
    return entries


def parse_untracked(text: str) -> list[Entry]:
    return [Entry("A", (line,)) for line in text.splitlines() if line.strip()]


def _judge_path(status: str, path: str) -> str | None:
    """None when ``path`` is in scope with ``status``, else the reason it is not."""
    if not path or path.startswith("/") or posixpath.normpath(path) != path:
        return "路徑不正規"
    if status == "D" and path.startswith("tests/"):
        return "刪除測試檔"
    for pattern in DENY:
        if match(path, pattern):
            return f"拒絕清單 {pattern}"
    for pattern, statuses in ALLOW:
        if match(path, pattern):
            if status in statuses:
                return None
            return f"允許清單 {pattern} 不允許狀態 {status}"
    return "不在允許清單"


def classify(entries: Sequence[Entry]) -> list[Problem]:
    """Every reason the change is not tool-only; empty means it is."""
    if not entries:
        return [Problem("", "", "空 diff")]
    problems = []
    for entry in entries:
        if entry.status not in _KNOWN_STATUSES:
            problems.extend(Problem(entry.status, p, "無法辨識的狀態") for p in entry.paths)
            continue
        expected = 2 if entry.status in "RC" else 1
        if len(entry.paths) != expected:
            problems.append(Problem(entry.status, " ".join(entry.paths), "無法解析的行"))
            continue
        for path in entry.paths:
            reason = _judge_path(entry.status, path)
            if reason is not None:
                problems.append(Problem(entry.status, path, reason))
    return problems


def render(problems: Iterable[Problem]) -> str:
    problems = list(problems)
    if not problems:
        return IN_SCOPE + "\n"
    lines = [OUT_OF_SCOPE]
    lines += [f"  {p.status or '-'} {p.path or '-'}  {p.reason}" for p in problems]
    return "\n".join(lines) + "\n"


def _git(repo: str, *args: str) -> str:
    try:
        done = subprocess.run(["git", "-C", repo, *args], capture_output=True, text=True,
                              check=False)
    except OSError as exc:
        raise ScopeError(f"git 無法執行：{exc}") from exc
    if done.returncode != 0:
        raise ScopeError(f"git {' '.join(args)} 失敗：{done.stderr.strip()}")
    return done.stdout


def collect(repo: str, base: str | None) -> list[Entry]:
    if base is None:
        base = _git(repo, "merge-base", "HEAD", "@{upstream}").strip()
    entries = parse_name_status(_git(repo, "diff", "--name-status", "-M", "--no-color",
                                     f"{base}...HEAD"))
    entries += parse_name_status(_git(repo, "diff", "--name-status", "-M", "--no-color",
                                      "--cached"))
    entries += parse_name_status(_git(repo, "diff", "--name-status", "-M", "--no-color"))
    entries += parse_untracked(_git(repo, "ls-files", "--others", "--exclude-standard"))
    return entries


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--base", default=None,
                        help="the commit the change is measured from (default: the merge base "
                             "with the upstream branch)")
    parser.add_argument("--repo", default=".", help="the repository (default: the current one)")
    args = parser.parse_args(argv)
    try:
        problems = classify(collect(args.repo, args.base))
    except ScopeError as exc:
        problems = [Problem("", "", str(exc))]
    sys.stdout.write(render(problems))
    return 0 if not problems else 1


if __name__ == "__main__":
    sys.exit(main())
