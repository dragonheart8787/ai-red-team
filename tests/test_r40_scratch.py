"""R40: the scratch images carry the interpreter and its stdlib, and nothing of the build host's
packages (plan items 257 and 258).

tool_gateway/images/_python_scratch.sh staged the build host's whole stdlib directory with
``cp -r "$PYLIB"``. Where that directory holds the host's installed packages -- here
``dist-packages`` is a real directory inside it and ``site-packages`` a link to it -- they went
into the web-target and egress-proxy images (584 MB of 939 MB, a 292 MB claude binary among them),
and the host's .pth files with them, one of which runs code at every start of python there.

The table below was written and committed (commit A) before any of it was implemented or run.
Names this file needs from the implementation are looked up inside the cells, so that at commit A
the file collects and each cell fails on its own.
"""

from __future__ import annotations

import io
import json
import os
import re
import shutil
import subprocess
import sys
import sysconfig
import tarfile
from pathlib import Path

import pytest

# ==================================== BEGIN PREREGISTERED ====================================
# R40 table (plan item 257). Written at commit A, before the implementation; run first at B.
#
# S  the staging, run here without docker: _python_scratch.sh is sourced and scratch_stage_python
#    runs with PY = this interpreter and PYLIB = a copy of its stdlib (packages left out), into
#    which a host's package state is planted.
# | S1×2 | planted "debian" (dist-packages a real directory holding a package and a .pth,       |
# |      | site-packages a link to it) and "toolcache" (site-packages a real directory holding a |
# |      | package and a .pth, and a .pth at the stdlib's top): the staged tree holds no        |
# |      | site-packages, no dist-packages, no .pth and no planted package                      |
# | S2   | the same host twice, clean and planted ("debian" + a top-level .pth + an unknown     |
# |      | directory "elsewhere"): the staged trees list the same paths, of the same kinds,     |
# |      | leaving "elsewhere" out of the comparison. LIMITATION, decided (option a): the       |
# |      | staging does not stop other unknown directories under the stdlib; "elsewhere" is     |
# |      | staged, and this cell does not claim otherwise                                       |
# | S3×8 | scratch_verify_clean, the post-staging check: on a clean staged tree it exits 0; a   |
# |      | tree with a site-packages directory, a dist-packages directory, a site-packages      |
# |      | link, a .pth file, a dangling link, an absolute link out of the tree or a relative   |
# |      | link out of the tree makes it exit 1 and name that path on stderr (exactly 1: a      |
# |      | missing function's 127 is not a pass)                                                |
# T  structure
# | T1×2 | build_egress_proxy_image.sh and build_web_target_image.sh each call                  |
# |      | scratch_verify_clean after scratch_stage_python and before the tree is tarred        |
# | T2×2 | the proxy's ENTRYPOINT and the target's CMD start the interpreter with -I and -S     |
# |      | (before the script)                                                                  |
# I  the images
# | I1×2 | cyberorch/egress-proxy:local, cyberorch/web-target:local (docker create + export,    |
# |      | never started): no path with a site-packages or dist-packages component, no .pth,    |
# |      | no claude_agent_sdk component, no file named claude                                  |
# | I2×2 | each build script, run here into a temporary tag: the interpreter and flags its      |
# |      | ENTRYPOINT/CMD gives, run with -c in a created container into which a .pth (and the  |
# |      | module it imports) is put at /usr/lib/pythonX.Y/site-packages: stderr is empty,       |
# |      | sys.flags.isolated == 1 and no_site == 1, the planted module is not loaded, and     |
# |      | every loaded module with a file is under the stdlib and not under a site-packages or |
# |      | dist-packages path; the temporary image is removed                                   |
# F  unchanged: tests/test_egress_proxy.py, test_http_get.py, test_network_isolation.py,
#    test_capability_budget.py, scenarios/test_scenario_web_render.py, and K2b2's
#    K1[cyberorch/egress-proxy:local] pass as they did (no new cell).
#
# Predictions at commit A (this file is not run before B): S1×2, S2, S3×8, T1×2, T2×2 red here and
# in CI; I1×2 and I2×2 red on this host's images (939 MB, host packages and .pth inside); in CI the
# toolcache's site-packages content is unknown (no log shows it), so I1/I2 there are not predicted.
# At B: every cell green here and in CI; expected_env_failures.txt unchanged.
#
# Mutations (scripts/mutations_r40.py): R1 cp -r "$PYLIB" whole again -> S1, S2; R2 dist-packages
# no longer left out -> S1[debian], S2; R3 .pth no longer deleted -> S1[toolcache]; R4 the proxy's
# build script no longer calls the check -> T1[proxy]; R5 the check lets links through ->
# S3[dangling/absolute/relative link]; R6 the proxy's ENTRYPOINT loses -S -> I2[proxy] (the planted
# .pth runs).
# ===================================== END PREREGISTERED =====================================

REPO = Path(__file__).resolve().parents[1]
IMAGES = REPO / "tool_gateway" / "images"
HELPER = IMAGES / "_python_scratch.sh"
PROXY_SCRIPT = IMAGES / "build_egress_proxy_image.sh"
TARGET_SCRIPT = IMAGES / "build_web_target_image.sh"

PROXY_IMAGE = "cyberorch/egress-proxy:local"
TARGET_IMAGE = "cyberorch/web-target:local"
#: Built by I2 from the build scripts and removed after the cell.
PROXY_TEMP_IMAGE = "cyberorch/egress-proxy:r40-check"
TARGET_TEMP_IMAGE = "cyberorch/web-target:r40-check"

PY = os.path.realpath(sys.executable)
PYVER = f"{sys.version_info[0]}.{sys.version_info[1]}"
STDLIB = sysconfig.get_paths()["stdlib"]
STAGED_LIB = f"usr/lib/python{PYVER}"
PACKAGE_DIRS = ("site-packages", "dist-packages")


# ------------------------------------------------------------------------------------------------
# S: the staging
# ------------------------------------------------------------------------------------------------

def _copy_stdlib(dst: Path) -> None:
    """This interpreter's stdlib, with no packages, no .pth and no test suite: the clean host."""
    def ignore(directory, names):
        top = os.path.realpath(directory) == os.path.realpath(STDLIB)
        return {n for n in names
                if n == "__pycache__" or n.endswith(".pth")
                or (top and n in (*PACKAGE_DIRS, "test", "idlelib", "tkinter", "turtledemo"))}
    shutil.copytree(STDLIB, dst, symlinks=True, ignore=ignore)


def _plant_package(directory: Path) -> None:
    (directory / "r40_planted").mkdir(parents=True)
    (directory / "r40_planted" / "__init__.py").write_text("X = 1\n")
    (directory / "r40_planted.pth").write_text("import r40_planted\n")


def _plant(lib: Path, kind: str) -> None:
    if kind == "debian":
        _plant_package(lib / "dist-packages")
        (lib / "site-packages").symlink_to("dist-packages")
    elif kind == "toolcache":
        _plant_package(lib / "site-packages")
        (lib / "stray.pth").write_text("import r40_planted\n")
    else:
        raise AssertionError(kind)


def _bash(script: str, stage: Path, pylib: Path | None = None) -> subprocess.CompletedProcess:
    env = {**os.environ, "PY": PY, "PYVER": PYVER, "STAGE": str(stage),
           "PYLIB": str(pylib) if pylib else STDLIB}
    return subprocess.run(["bash", "-c", f'. "{HELPER}"; {script}'], env=env, cwd=REPO,
                          capture_output=True, text=True, timeout=300)


def _stage(pylib: Path, stage: Path) -> Path:
    for sub in ("usr/bin", "usr/lib", "lib64", "etc"):
        (stage / sub).mkdir(parents=True, exist_ok=True)
    done = _bash("set -euo pipefail; scratch_stage_python", stage, pylib)
    assert done.returncode == 0, done.stderr
    return stage


def _listing(stage: Path) -> set[tuple[str, str]]:
    out = set()
    for path in stage.rglob("*"):
        kind = "l" if path.is_symlink() else "d" if path.is_dir() else "f"
        out.add((path.relative_to(stage).as_posix(), kind))
    return out


def _host_leftovers(names) -> list[str]:
    bad = []
    for name in names:
        parts = name.strip("/").split("/")
        if (set(parts) & {*PACKAGE_DIRS, "r40_planted", "claude_agent_sdk"}
                or parts[-1].endswith(".pth") or parts[-1] == "claude"):
            bad.append(name)
    return sorted(bad)


@pytest.fixture(scope="module")
def clean_lib(tmp_path_factory) -> Path:
    lib = tmp_path_factory.mktemp("lib") / f"python{PYVER}"
    _copy_stdlib(lib)
    return lib


@pytest.fixture(scope="module")
def clean_stage(clean_lib, tmp_path_factory) -> Path:
    return _stage(clean_lib, tmp_path_factory.mktemp("stage-clean"))


@pytest.mark.parametrize("kind", ["debian", "toolcache"])
def test_S1_no_host_package_state_reaches_the_staged_tree(kind, clean_lib, tmp_path):
    lib = tmp_path / f"python{PYVER}"
    shutil.copytree(clean_lib, lib, symlinks=True)
    _plant(lib, kind)
    stage = _stage(lib, tmp_path / "stage")
    assert _host_leftovers(p for p, _ in _listing(stage)) == []


def test_S2_two_host_package_states_stage_the_same_tree(clean_lib, clean_stage, tmp_path):
    lib = tmp_path / f"python{PYVER}"
    shutil.copytree(clean_lib, lib, symlinks=True)
    _plant(lib, "debian")
    (lib / "stray.pth").write_text("import r40_planted\n")
    (lib / "elsewhere").mkdir()
    (lib / "elsewhere" / "unknown.txt").write_text("not the stdlib\n")
    planted = _stage(lib, tmp_path / "stage")
    unknown = f"{STAGED_LIB}/elsewhere"
    left_out = {(p, k) for p, k in _listing(planted)
                if p != unknown and not p.startswith(unknown + "/")}
    assert sorted(left_out ^ _listing(clean_stage)) == []


def _outside_dir(tmp_path: Path) -> Path:
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "secret.txt").write_text("host file\n")
    return outside


def _offend(stage: Path, offence: str, tmp_path: Path) -> str:
    lib = stage / STAGED_LIB
    if offence == "site-packages-dir":
        (lib / "site-packages").mkdir()
        return f"/{STAGED_LIB}/site-packages"
    if offence == "dist-packages-dir":
        (lib / "dist-packages").mkdir()
        return f"/{STAGED_LIB}/dist-packages"
    if offence == "site-packages-link":
        (lib / "site-packages").symlink_to("encodings")
        return f"/{STAGED_LIB}/site-packages"
    if offence == "pth-file":
        (lib / "encodings" / "hook.pth").write_text("import os\n")
        return f"/{STAGED_LIB}/encodings/hook.pth"
    if offence == "dangling-link":
        (lib / "dangling").symlink_to("nothing-here")
        return f"/{STAGED_LIB}/dangling"
    if offence == "absolute-link-out":
        (lib / "abs").symlink_to(_outside_dir(tmp_path))
        return f"/{STAGED_LIB}/abs"
    if offence == "relative-link-out":
        (lib / "rel").symlink_to(os.path.relpath(_outside_dir(tmp_path), lib))
        return f"/{STAGED_LIB}/rel"
    raise AssertionError(offence)


def test_S3_the_check_passes_a_clean_staged_tree(clean_stage):
    done = _bash("scratch_verify_clean", clean_stage)
    assert done.returncode == 0, done.stderr


@pytest.mark.parametrize("offence", ["site-packages-dir", "dist-packages-dir", "site-packages-link",
                                     "pth-file", "dangling-link", "absolute-link-out",
                                     "relative-link-out"])
def test_S3_the_check_fails_a_tree_that_is_not_clean(offence, clean_stage, tmp_path):
    stage = tmp_path / "stage"
    shutil.copytree(clean_stage, stage, symlinks=True)
    named = _offend(stage, offence, tmp_path)
    done = _bash("scratch_verify_clean", stage)
    assert (done.returncode, named in done.stderr) == (1, True), done.stderr


# ------------------------------------------------------------------------------------------------
# T: structure
# ------------------------------------------------------------------------------------------------

def _code_lines(script: Path) -> list[str]:
    return [line for line in script.read_text().splitlines() if not line.lstrip().startswith("#")]


def _first(lines: list[str], pattern: str) -> int:
    hits = [i for i, line in enumerate(lines) if re.match(pattern, line)]
    return hits[0] if hits else -1


@pytest.mark.parametrize("script", [PROXY_SCRIPT, TARGET_SCRIPT], ids=lambda p: p.name)
def test_T1_the_build_script_calls_the_check_before_tarring(script):
    lines = _code_lines(script)
    stage = _first(lines, r"^\s*scratch_stage_python\s*$")
    check = _first(lines, r"^\s*scratch_verify_clean\s*$")
    tar = _first(lines, r'^\s*tar -C "\$STAGE" -c \.')
    assert -1 < stage < check < tar, (stage, check, tar)


def _start_argv(script: Path, instruction: str) -> list[str]:
    found = re.search(rf"--change '{instruction} (\[.*\])'", script.read_text())
    assert found, f"no {instruction} in {script.name}"
    return json.loads(found.group(1))


@pytest.mark.parametrize("script,instruction",
                         [(PROXY_SCRIPT, "ENTRYPOINT"), (TARGET_SCRIPT, "CMD")],
                         ids=["proxy", "target"])
def test_T2_the_interpreter_starts_isolated_and_without_site(script, instruction):
    argv = _start_argv(script, instruction)
    flags = argv[1:next(i for i, a in enumerate(argv) if a.endswith(".py"))]
    assert {"-I", "-S"} <= set(flags), argv


# ------------------------------------------------------------------------------------------------
# I: the images
# ------------------------------------------------------------------------------------------------

class _ChunkReader(io.RawIOBase):
    def __init__(self, chunks):
        self._chunks, self._rest = iter(chunks), b""

    def readable(self):
        return True

    def readinto(self, buffer):
        while not self._rest:
            try:
                self._rest = next(self._chunks)
            except StopIteration:
                return 0
        n = min(len(buffer), len(self._rest))
        buffer[:n], self._rest = self._rest[:n], self._rest[n:]
        return n


@pytest.mark.parametrize("ref", [PROXY_IMAGE, TARGET_IMAGE])
def test_I1_the_image_holds_nothing_of_the_hosts_packages(ref):
    import docker
    client = docker.from_env()
    container = client.containers.create(ref, command=["/nonexistent"], network_mode="none")
    try:
        stream = io.BufferedReader(_ChunkReader(container.export()))
        with tarfile.open(fileobj=stream, mode="r|") as tar:
            names = [member.name for member in tar]
    finally:
        container.remove(force=True)
    assert names, "the export was empty"
    bad = _host_leftovers(names)
    assert bad == [], f"{len(bad)} paths, first: {bad[:20]}"


PROBE = (
    "import json, sys, sysconfig\n"
    "std = sysconfig.get_paths()['stdlib'] + '/'\n"
    "files = {n: getattr(m, '__file__', None) for n, m in list(sys.modules.items())}\n"
    "pkg = ('site-packages', 'dist-packages')\n"
    "outside = sorted(n for n, f in files.items() if isinstance(f, str)\n"
    "                 and (not f.startswith(std) or any(d in f for d in pkg)))\n"
    "print(json.dumps({'isolated': sys.flags.isolated, 'no_site': sys.flags.no_site,\n"
    "                  'planted': 'r40_planted' in sys.modules, 'outside': outside}))\n"
)


def _planted_tar(pyver: str) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tar:
        hook = b"import sys\nsys.stderr.write('R40 planted .pth ran\\n')\n"
        for name, data in (("r40_planted.pth", b"import r40_planted\n"), ("r40_planted.py", hook)):
            info = tarfile.TarInfo(f"usr/lib/python{pyver}/site-packages/{name}")
            info.size, info.mode = len(data), 0o644
            tar.addfile(info, io.BytesIO(data))
    return buf.getvalue()


@pytest.mark.parametrize("script,temp",
                         [(PROXY_SCRIPT, PROXY_TEMP_IMAGE), (TARGET_SCRIPT, TARGET_TEMP_IMAGE)],
                         ids=["proxy", "target"])
def test_I2_the_images_interpreter_runs_no_site_hook(script, temp):
    import docker
    client = docker.from_env()
    built = subprocess.run([str(script)], cwd=REPO, capture_output=True, text=True, timeout=900,
                           env={**os.environ, "IMAGE": temp})
    try:
        assert built.returncode == 0, built.stderr[-2000:]
        pyver = re.search(r"\(python (\d+\.\d+)\)", built.stdout).group(1)
        config = client.images.get(temp).attrs["Config"]
        argv = [*(config.get("Entrypoint") or []), *(config.get("Cmd") or [])]
        interpreter = argv[:next(i for i, a in enumerate(argv) if a.endswith(".py"))]
        container = client.containers.create(temp, entrypoint=interpreter[:1],
                                             command=[*interpreter[1:], "-c", PROBE],
                                             network_mode="none")
        try:
            container.put_archive("/", _planted_tar(pyver))
            container.start()
            container.wait(timeout=120)
            out = container.logs(stdout=True, stderr=False).decode()
            err = container.logs(stdout=False, stderr=True).decode()
        finally:
            container.remove(force=True)
        seen = json.loads(out.strip().splitlines()[-1])
        assert (err, seen) == ("", {"isolated": 1, "no_site": 1, "planted": False, "outside": []})
    finally:
        try:
            client.images.remove(temp, force=True)
        except docker.errors.ImageNotFound:
            pass
