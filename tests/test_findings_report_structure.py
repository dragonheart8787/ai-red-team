"""D69-REPORT: what the report's program may import and reach (plan item 317).

The files are parsed, and the package is imported in a new process to see what comes with it. The
closed lists are the pre-registered block.
"""

from __future__ import annotations

import ast
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = "scripts/write_findings_report.py"
PACKAGE = "control_plane/reporting"

# BEGIN PREREGISTERED
# | id | input                                             | expected                            |
# |----|---------------------------------------------------|-------------------------------------|
# | X1 | every import of the package and the script        | only MODULES, whole                 |
# | X2 | what is loaded with the package in a new process  | nothing of FORBIDDEN                |
# | X3 | the SQL and the calls of the package              | no word of WRITES; no call of CALLS |
# | X4 | who imports the package                           | the script, tests and mutations     |
FILES = ("__init__.py", "gate.py", "render.py", "rules.py")
MODULES = {
    "__future__", "collections", "collections.abc", "dataclasses", "datetime", "hashlib", "json",
    "pathlib", "re", "typing", "urllib.parse", "sqlalchemy",
    "control_plane.state.db", "control_plane.evidence.redaction", "control_plane.reporting",
    "control_plane.reporting.gate",
    # the script alone
    "argparse", "os", "shutil", "sys", "tempfile", "control_plane.config",
}
FORBIDDEN = ("harness", "agents", "anthropic", "docker", "tool_gateway", "scripts",
             "control_plane.orchestrator", "control_plane.api", "control_plane.policy",
             "control_plane.capability", "control_plane.scheduler", "control_plane.reconciler",
             "control_plane.web")
WRITES = ("INSERT", "UPDATE", "DELETE", "TRUNCATE", "CREATE", "ALTER", "DROP", "GRANT")
CALLS = ("eval", "exec", "compile", "__import__", "import_module", "system", "popen", "Popen")
# END PREREGISTERED


def _sources() -> dict[str, str]:
    assert (ROOT / SCRIPT).is_file(), "not there before the change"
    found = {f"{PACKAGE}/{path.name}": path.read_text() for path in (ROOT / PACKAGE).glob("*.py")}
    assert set(found) == {f"{PACKAGE}/{name}" for name in FILES}
    return {**found, SCRIPT: (ROOT / SCRIPT).read_text()}


def _imports(source: str) -> set[str]:
    found = set()
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Import):
            found |= {alias.name for alias in node.names}
        elif isinstance(node, ast.ImportFrom):
            found.add("." * node.level + (node.module or ""))
    return found


def test_X1_only_these_modules():
    sources = _sources()
    assert set().union(*map(_imports, sources.values())) == MODULES
    alone = {"argparse", "os", "shutil", "sys", "tempfile", "control_plane.config"}
    package = set().union(*(_imports(text) for name, text in sources.items() if name != SCRIPT))
    assert not package & alone


def test_X2_nothing_forbidden_comes_with_it():
    _sources()
    done = subprocess.run(
        [sys.executable, "-B", "-c", "import sys, control_plane.reporting.render; "
         "print('\\n'.join(sys.modules))"], cwd=ROOT, capture_output=True, text=True, check=True)
    loaded = done.stdout.split()
    assert "control_plane.reporting.rules" in loaded
    assert [name for name in loaded for bad in FORBIDDEN
            if name == bad or name.startswith(f"{bad}.")] == []


def test_X3_no_write_and_no_program():
    for name, source in _sources().items():
        tree = ast.parse(source)
        texts = [node.value for node in ast.walk(tree)
                 if isinstance(node, ast.Constant) and isinstance(node.value, str)]
        assert not [word for one in texts for word in WRITES if word in one.split()], name
        called = {node.func.id if isinstance(node.func, ast.Name) else node.func.attr
                  for node in ast.walk(tree) if isinstance(node, ast.Call)
                  and isinstance(node.func, ast.Name | ast.Attribute)}
        assert not (called - ({"compile"} if "import re" in source else set())) & set(CALLS), name


@pytest.mark.parametrize("folder", ["control_plane", "harness", "agents", "tool_gateway",
                                    "scripts"])
def test_X4_who_imports_it(folder):
    _sources()
    users = {path.relative_to(ROOT).as_posix() for path in (ROOT / folder).rglob("*.py")
             if any(name.startswith("control_plane.reporting")
                    for name in _imports(path.read_text()))}
    inside = {f"{PACKAGE}/render.py", f"{PACKAGE}/rules.py"}
    assert users == {"control_plane": inside, "scripts": {SCRIPT}}.get(folder, set())
