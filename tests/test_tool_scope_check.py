"""scripts/check_tool_scope.py: the line between a tool-only change and everything else (K2a).

The owner's local rule (plan item 249) lets a tool-only commit skip the local full run; this file
checks the script that decides what tool-only means. Cells S1-S16 feed the decision given
differences; S17-S19 run the script on a temporary git repository; S20 checks that the deny list
still names paths that exist. The table is in tests/test_tool_conformance.py (BEGIN PREREGISTERED).
"""

from __future__ import annotations

import importlib.util
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts" / "check_tool_scope.py"

_spec = importlib.util.spec_from_file_location("check_tool_scope", SCRIPT)
scope = importlib.util.module_from_spec(_spec)
sys.modules["check_tool_scope"] = scope
_spec.loader.exec_module(scope)


def _judge(name_status: str = "", untracked: str = ""):
    entries = scope.parse_name_status(name_status) + scope.parse_untracked(untracked)
    return scope.classify(entries)


def _paths(problems):
    return sorted(p.path for p in problems)


# --- S1-S17: the decision, on given differences ----------------------------------------------

def test_S1_a_changed_adapter_alone_is_in_scope():
    assert _judge("M\ttool_gateway/adapters/gitleaks.py\n") == []


def test_S2_a_new_tool_before_its_registration_is_in_scope():
    diff = ("A\ttool_gateway/adapters/trufflehog.py\n"
            "A\ttool_gateway/images/trufflehog.Dockerfile\n"
            "A\ttool_gateway/images/build_trufflehog_image.sh\n"
            "A\ttests/test_trufflehog_adapter.py\n"
            "M\ttests/tool_rows.py\n"
            "A\tdocs/ADR_TRUFFLEHOG.md\n"
            "M\tdocs/D69_IMPLEMENTATION_PLAN.md\n")
    assert _judge(diff) == []


def test_S3_an_adapter_with_the_sandbox_is_out_and_only_the_sandbox_is_named():
    problems = _judge("M\ttool_gateway/adapters/gitleaks.py\nM\ttool_gateway/sandbox.py\n")
    assert _paths(problems) == ["tool_gateway/sandbox.py"]
    out = scope.render(problems)
    assert out.splitlines()[0] == "超出，退回全量"
    assert "tool_gateway/sandbox.py" in out.splitlines()[1]
    assert scope.render([]) == "工具範圍內，可走選 3\n"


def test_S4_a_change_to_the_script_itself_is_out():
    assert _paths(_judge("M\tscripts/check_tool_scope.py\n")) == ["scripts/check_tool_scope.py"]


def test_S5_a_rename_out_of_the_scope_is_out():
    problems = _judge("R100\ttool_gateway/adapters/foo.py\tcontrol_plane/foo.py\n")
    assert _paths(problems) == ["control_plane/foo.py"]


def test_S6_a_rename_into_the_scope_is_judged_by_its_old_path_too():
    problems = _judge("R090\tcontrol_plane/foo.py\ttool_gateway/adapters/foo.py\n")
    assert _paths(problems) == ["control_plane/foo.py"]


def test_S7_a_deleted_test_file_is_out():
    problems = _judge("D\ttests/test_gitleaks_adapter.py\n")
    assert [p.reason for p in problems] == ["刪除測試檔"]


def test_S8_the_nmap_adapter_is_out():
    assert _paths(_judge("M\ttool_gateway/adapters/nmap.py\n")) == ["tool_gateway/adapters/nmap.py"]


def test_S9_a_path_that_is_not_canonical_is_out():
    problems = _judge("M\ttool_gateway/adapters/../sandbox.py\n")
    assert [p.reason for p in problems] == ["路徑不正規"]


def test_S10_a_subdirectory_of_the_adapters_is_out():
    problems = _judge("A\ttool_gateway/adapters/sub/x.py\n")
    assert [p.reason for p in problems] == ["不在允許清單"]


def test_S11_an_empty_difference_is_out():
    problems = _judge("")
    assert [p.reason for p in problems] == ["空 diff"]
    assert scope.render(problems).splitlines()[0] == "超出，退回全量"


def test_S12_a_status_the_script_does_not_know_is_out():
    problems = _judge("X\ttool_gateway/adapters/gitleaks.py\nT\ttool_gateway/adapters/semgrep.py\n")
    assert [p.reason for p in problems] == ["無法辨識的狀態", "無法辨識的狀態"]


def test_S13_an_untracked_file_out_of_scope_is_out():
    problems = _judge("M\ttool_gateway/adapters/gitleaks.py\n", untracked="foo/bar.py\n")
    assert _paths(problems) == ["foo/bar.py"]


def test_S14_a_registered_test_is_out():
    problems = _judge("M\ttests/test_shadow_runner_guard.py\n")
    assert [p.reason for p in problems] == ["拒絕清單 tests/test_shadow_*"]


def test_S15_the_workflow_is_out():
    problems = _judge("M\t.github/workflows/test.yml\n")
    assert [p.reason for p in problems] == ["拒絕清單 .github/**"]


def test_S16_an_existing_adr_changed_is_out_a_new_one_is_in():
    assert _paths(_judge("M\tdocs/ADR_GITLEAKS.md\n")) == ["docs/ADR_GITLEAKS.md"]
    assert _judge("A\tdocs/ADR_TRUFFLEHOG.md\n") == []


# --- S17-S19: the script on a real repository ------------------------------------------------

def _repo(tmp_path: Path) -> tuple[Path, str]:
    repo = tmp_path / "repo"
    (repo / "tool_gateway" / "adapters").mkdir(parents=True)
    (repo / "tests").mkdir()
    (repo / "tool_gateway" / "adapters" / "gitleaks.py").write_text("x = 1\n")
    (repo / "tool_gateway" / "sandbox.py").write_text("y = 1\n")

    def git(*args):
        return subprocess.run(["git", "-c", "user.email=k2a@example.invalid",
                               "-c", "user.name=k2a", "-C", str(repo), *args],
                              capture_output=True, text=True, check=True).stdout
    git("init", "-q")
    git("add", "-A")
    git("commit", "-q", "-m", "base")
    return repo, git("rev-parse", "HEAD").strip()


def _run(*args) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, str(SCRIPT), *args], capture_output=True, text=True,
                          check=False)


def test_S17_a_base_git_cannot_read_is_out(tmp_path):
    repo, _ = _repo(tmp_path)
    done = _run("--repo", str(repo), "--base", "no-such-ref")
    assert done.returncode == 1
    assert done.stdout.splitlines()[0] == "超出，退回全量"


def test_S18_a_tool_only_working_tree_is_in(tmp_path):
    repo, base = _repo(tmp_path)
    (repo / "tool_gateway" / "adapters" / "gitleaks.py").write_text("x = 2\n")
    (repo / "tests" / "test_gitleaks_adapter.py").write_text("def test_x():\n    pass\n")
    done = _run("--repo", str(repo), "--base", base)
    assert (done.returncode, done.stdout) == (0, "工具範圍內，可走選 3\n"), done


def test_S19_a_staged_change_to_the_sandbox_is_out(tmp_path):
    repo, base = _repo(tmp_path)
    (repo / "tool_gateway" / "sandbox.py").write_text("y = 2\n")
    subprocess.run(["git", "-C", str(repo), "add", "tool_gateway/sandbox.py"], check=True)
    done = _run("--repo", str(repo), "--base", base)
    assert done.returncode == 1
    lines = done.stdout.splitlines()
    assert lines[0] == "超出，退回全量"
    assert lines[1:] == ["  M tool_gateway/sandbox.py  拒絕清單 tool_gateway/sandbox.py"]


# --- S20: the deny list names what is there --------------------------------------------------

def test_S20_every_deny_entry_still_names_something_in_the_repository():
    stale = []
    for pattern in scope.DENY:
        if pattern.endswith("/**"):
            found = any(p.is_dir() for p in ROOT.glob(pattern[:-3]))
        else:
            found = any(p.is_file() for p in ROOT.glob(pattern))
        if not found:
            stale.append(pattern)
    assert stale == [], f"deny entries that name nothing: {stale}"
