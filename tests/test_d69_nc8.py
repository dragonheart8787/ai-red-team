"""D69-NC-8 (plan items 192-194): every mutation catalogue's anchors, by rule and with no list.

D69-NC-7's table (item 190) kept two lists that change over time inside its pre-registered block;
it is moved to tests/fixtures/d69_nc7/ and this table replaces its C-rows with rules only. C1 checks
every anchor of every catalogue the way the mutation runner applies an entry's edits; C2 checks that
C1 saw every catalogue, found by another way; C3 checks that what C1 does not check has nothing for
it to check; C4 checks that the mutants D69-NC-8 rewrote say so.

Nothing here runs a mutation, a model, a container or the database: the catalogues are imported and
the files they name are read.
"""

from __future__ import annotations

import glob
import importlib
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent

# BEGIN PREREGISTERED
# (plan item 193; written before the first run, not to be changed after it)
#
# Rules only: no list here changes when a mutation is added, repaired or retired. The one list is
# the five mutants D69-NC-8 rewrote (item 192), which is a fact of this change.
REWRITTEN = ("D68-S3-d", "D68-S3-e", "D68-DP15-v", "D63-n", "D66-E-c")
NOTE = "D69-NC-8"
#
# | id | input                                         | assertion                             |
# |----|-----------------------------------------------|---------------------------------------|
# | C1 | every catalogue scripts/mutations_*.py; one   | each Edit.old occurs Edit.count times |
# |    | cell per mutation that is not retired and has | in its file, counted as the runner    |
# |    | an Edit; no exclusion list                    | applies them (in memory, an entry's   |
# |    |                                               | later edit after its earlier ones)    |
# | C2 | the modules C1 scanned                        | equal to the files of scripts/ whose  |
# |    |                                               | names start with "mutations_" and end |
# |    |                                               | with ".py", listed with               |
# |    |                                               | Path.iterdir(), a function of its own |
# | C3 | one cell per mutation that is not retired and | it has no Edit, and it has sql_up,    |
# |    | that C1 does not check                        | build_sql or prepare                  |
# | C4 | each of REWRITTEN                             | its summary contains NOTE             |
#
# Before the fix: C1 fails for the fourteen stale mutations of item 192 (D63-n, D66-E-c, D66-E-d,
# D68-S2-g, S2-h, S2-j, S3-a, S3-b, S3-d, S3-e, S4-j, S5-b, S5-h, DP15-v) and passes for every other
# cell; C2 and C3 pass; C4 fails in its five cells.
# END PREREGISTERED


def _scanned_modules():
    """C1's way to the catalogues: a glob of scripts/mutations_*.py, in name order."""
    return sorted(Path(p).stem for p in glob.glob(str(ROOT / "scripts" / "mutations_*.py")))


def _listed_modules():
    """C2's other way: the directory listing of scripts/, by name."""
    return sorted(path.name[:-len(".py")] for path in (ROOT / "scripts").iterdir()
                  if path.is_file() and path.name.startswith("mutations_")
                  and path.name.endswith(".py"))


def _entries():
    """(module, entry) of every catalogue C1 scans."""
    return [(name, entry) for name in _scanned_modules()
            for entry in importlib.import_module(f"scripts.{name}").CATALOGUE]


def _counts(entry):
    """(edit number, path, occurrences, Edit.count) of each Edit of ``entry``, the way
    ``scripts/mutation_check.run`` meets them: an entry's later edit sees its earlier ones."""
    texts: dict[str, str] = {}
    counted = []
    for number, edit in enumerate(entry.edits, 1):
        if edit.path not in texts:
            path = ROOT / edit.path
            texts[edit.path] = path.read_text() if path.exists() else ""
        counted.append((number, edit.path, texts[edit.path].count(edit.old), edit.count))
        texts[edit.path] = texts[edit.path].replace(edit.old, edit.new)
    return counted


def _in_c1(entry) -> bool:
    return entry.retired is None and bool(entry.edits)


@pytest.mark.parametrize("entry", [entry for _name, entry in _entries() if _in_c1(entry)],
                         ids=lambda entry: entry.id)
def test_C1_every_anchor_occurs_as_often_as_its_edit_says(entry):
    wrong = [(n, path, found, wanted) for n, path, found, wanted in _counts(entry)
             if found != wanted]
    assert wrong == [], f"{entry.id}: (edit, file, occurrences, Edit.count) {wrong}"


def test_C2_c1_scanned_every_catalogue_file_of_scripts():
    scanned = sorted({name for name, _entry in _entries()})
    assert scanned == _listed_modules()


@pytest.mark.parametrize(
    "entry", [entry for _name, entry in _entries() if entry.retired is None and not _in_c1(entry)],
    ids=lambda entry: entry.id)
def test_C3_what_c1_does_not_check_has_no_edit_and_another_mutant(entry):
    assert not entry.edits, f"{entry.id} has an Edit that C1 does not check"
    assert entry.sql_up or entry.build_sql is not None or entry.prepare is not None, entry.id


@pytest.mark.parametrize("mutation_id", REWRITTEN)
def test_C4_a_rewritten_mutant_says_so(mutation_id):
    by_id = {entry.id: entry for _name, entry in _entries()}
    assert NOTE in by_id[mutation_id].summary, by_id[mutation_id].summary
