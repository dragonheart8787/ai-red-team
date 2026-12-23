"""Every mutation catalogue runs the test files that hold its targets (plan item 274).

``tests/test_d69_nc8.py`` checks that a mutation's anchor occurs. It did not show that 14 mutations
ran the wrong file (plan item 273): a module constant naming the test files was assigned twice, and
the later value replaced the earlier one for the entries above it that are built afterwards. Two
rules, one cell per catalogue each, and no list:

* the function a target names is defined in a test file its own mutation lists (by function and not
  by parameter: a cell a mutant adds, D69-NC8-2, exists only while the mutant is applied);
* no name is assigned twice at the top level of a catalogue module.

Nothing here runs a mutation or a test: the catalogues are imported and the files are parsed.
"""

from __future__ import annotations

import ast
import functools
import importlib
from collections import Counter
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parent.parent
MODULES = sorted(path.stem for path in (ROOT / "scripts").glob("mutations_*.py"))


@functools.cache
def _functions(path: str) -> frozenset[str]:
    """The names of the test functions ``path`` defines, or none when there is no such file."""
    file = ROOT / path
    if not file.is_file():
        return frozenset()
    return frozenset(node.name for node in ast.walk(ast.parse(file.read_text()))
                     if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef))


def _bare(test: str) -> str:
    """The function a test id or a target names: no file, class or parameter."""
    return test.partition("[")[0].rpartition("::")[2]


def wrong_targets(entries) -> list[tuple[str, str]]:
    """(mutation, what is wrong) for each listed file that is not there and each target that no
    listed test holds. A test listed as ``file::function`` holds that function alone."""
    wrong = []
    for entry in entries:
        if entry.retired is not None:
            continue
        held: set[str] = set()
        for test in entry.tests:
            path, _, inside = test.partition("::")
            if not (ROOT / path).is_file():
                wrong.append((entry.id, f"no file {path}"))
            defined = _functions(path)
            held |= {_bare(inside)} & defined if inside else defined
        wrong += [(entry.id, target) for target in entry.targets if _bare(target) not in held]
    return wrong


def assigned_twice(source: str) -> list[str]:
    names = Counter(
        name.id for node in ast.parse(source).body if isinstance(node, ast.Assign | ast.AnnAssign)
        for target in (node.targets if isinstance(node, ast.Assign) else [node.target])
        for name in ast.walk(target) if isinstance(name, ast.Name))
    return sorted(name for name, count in names.items() if count > 1)


@pytest.mark.parametrize("module", MODULES)
def test_every_target_is_in_a_file_its_own_mutation_runs(module):
    entries = list(importlib.import_module(f"scripts.{module}").CATALOGUE)
    assert entries and wrong_targets(entries) == []


@pytest.mark.parametrize("module", MODULES)
def test_no_name_is_assigned_twice_in_a_catalogue(module):
    assert assigned_twice((ROOT / "scripts" / f"{module}.py").read_text()) == []


def test_the_two_rules_see_what_they_are_for():
    here, name = "tests/test_mutation_catalogues.py", "test_the_two_rules_see_what_they_are_for"

    def entry(tests, target, retired=None):
        return SimpleNamespace(id="X", tests=tests, targets=(target,), retired=retired)

    assert wrong_targets([entry((here,), name), entry((f"{here}::{name}",), f"{name}[any]")]) == []
    assert wrong_targets([entry(("tests/test_d69_nc8.py",), name)]) == [("X", name)]
    assert wrong_targets([entry((f"{here}::test_other",), name)]) == [("X", name)]
    assert wrong_targets([entry(("tests/no_such.py",), name)]) == [
        ("X", "no file tests/no_such.py"), ("X", name)]
    assert wrong_targets([entry(("tests/no_such.py",), name, retired="gone")]) == []
    assert assigned_twice("A = 1\nB: int = 2\nA = 1\nB += 1\n") == ["A"]
