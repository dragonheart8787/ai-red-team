"""The tests see no registration of approvals but the one they hand in; the cells that ask what the
program itself says see that (D69-APPROVE, plan item 309).

``control_plane/api/approval_registration.REGISTERED`` is a constant of the program. While a shadow
is registered it is not empty, and a test that hands in its own run registration would be refused
for the difference between the two (``registrations_differ``). ``tests/conftest.py`` therefore gives
every test an empty one. It is a thing of the test process: the program has nothing that turns it
on. No model is called and no container is started.
"""

from __future__ import annotations

import ast
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from control_plane.api import approval_registration
from scripts.shadow_lab import shadow7_check
from tests import conftest

REPO = Path(__file__).resolve().parents[1]

# BEGIN PREREGISTERED
# Fixed before the change. Every cell asks for what the change adds first (_new) and fails before it
# with that, I2 and I5 for the fixture they name; and while shadow7_check.py is not there this file
# cannot be imported. FIXTURE is the name a test asks for to see the program's own registration.
#
# | id  | input                                              | expected                           |
# |-----|----------------------------------------------------|------------------------------------|
# | I1  | a test that asks for nothing                       | it sees the fixture's empty object |
# | I2  | a test that asks for FIXTURE                       | the object the program has, and    |
# |     |                                                    | what a new process reads           |
# | I3  | every test function of tests/ that asks for FIXTURE| EXEMPT, and no other; only tests/  |
# |     |                                                    | conftest.py defines it             |
# | I4  | the program's files (SHIPPED)                      | none names FIXTURE, the fixture or |
# |     |                                                    | its object; none sets REGISTERED;  |
# |     |                                                    | the isolation reads no environment |
# | I5  | the program's defaults, unisolated: the module, a  | nothing registered, the ledger's   |
# |     | new process                                        | switch off, no signers' file       |
# | I6  | the program's two registrations, read by a new     | they agree (_problems is empty)    |
# |     | process                                            |                                    |
# | I7  | the same question of a copy of the two files with  | no problem as it is; a problem for |
# |     | a whole registration (EXAMPLE), and each of WRONG  | each of WRONG: I6 would be red     |
#
# I5 says that nothing is registered: it changes with a registration and is put back after it, with
# the cells item 309 lists. I6 and I7 hold in both states.
FIXTURE = "approvals_as_registered"
EXEMPT = {
    ("tests/test_approval_isolation.py", "test_I2_a_test_that_asks_sees_the_programs_own"),
    ("tests/test_approval_isolation.py", "test_I5_nothing_is_registered_by_default"),
    ("tests/test_approval_document.py", "test_A10_the_registrations_of_the_program_name_no_test"),
}
SHIPPED = ("agents", "control_plane", "harness", "operator_console", "scripts", "tool_gateway")
#: One value of the example each: what is replaced, by what. The first ten are the entry's.
WRONG = {
    "the commit": ("commit='c'", "commit='d'"),
    "the first record": ("first_record='docs/X/records/obs1a.jsonl'",
                         "first_record='docs/X/records/obs1b.jsonl'"),
    "the state": ("state='docs/X/rows/obs1a.json'", "state='docs/X/rows/obs2a.json'"),
    "the request": ("request='docs/X/decisions/obs1.request'",
                    "request='docs/X/decisions/obs2.request'"),
    "the time": ("valid_for_seconds=86400", "valid_for_seconds=8640"),
    "an image": ("'web.get': IMAGES['cyberorch/nmap:local']",
                 "'web.get': IMAGES['cyberorch/egress-proxy:local']"),
    "the nameserver": ("dns_server='10.92.0.3'", "dns_server='10.92.0.4'"),
    "the nameserver's network": ("dns_network_allowlist=('10.92.0.0/29',)",
                                 "dns_network_allowlist=('10.92.0.0/28',)"),
    "the tool side": ("web_tool_network='10.92.0.8/29'", "web_tool_network='10.92.0.16/29'"),
    "the target side": ("web_target_network='10.82.0.0/24'", "web_target_network='10.82.0.0/16'"),
    "the engagement": ("{'ENG-X-1': One(", "{'ENG-X-2': One("),
    "the run's commit": ("REGISTERED_COMMIT = 'c'", "REGISTERED_COMMIT = 'd'"),
    "the run's nameserver": ("REGISTERED_DNS_SERVER = '10.92.0.3'",
                             "REGISTERED_DNS_SERVER = '10.92.0.4'"),
    "no approvals and a second part": ("REGISTERED = {'ENG-X-1'", "OTHER = {'ENG-X-1'"),
    "no run registered": ("REGISTERED_SHADOW = True", "REGISTERED_SHADOW = False"),
    "the signers not listed": ("(approval_document.ALLOWED_SIGNERS,)", "()"),
}
# END PREREGISTERED

EXAMPLE = {
    "scripts/run_shadow.py": """
from control_plane.api import approval_document
REGISTERED_COMMIT = 'c'
REGISTERED_FILES = (approval_document.ALLOWED_SIGNERS,)
REGISTERED_SHADOW = True
REGISTERED_RECORDS_DIR = 'docs/X/records'
REGISTERED_ENGAGEMENTS = ('ENG-X-1',)
REGISTERED_OBSERVATIONS = {'obs1a.jsonl': 'ENG-X-1'}
REGISTERED_CONTINUATIONS = {'obs1b.jsonl': 'obs1a.jsonl'}
REGISTERED_OPTIONAL_ACTIONS = ('dns.resolve', 'web.get', 'http.fingerprint')
REGISTERED_DNS_SERVER = '10.92.0.3'
REGISTERED_DNS_NETWORK_ALLOWLIST = ('10.92.0.0/29',)
REGISTERED_WEB_PORTS = (8080,)
REGISTERED_WEB_TOOL_NETWORK = '10.92.0.8/29'
REGISTERED_WEB_TARGET_NETWORK = '10.82.0.0/24'
""",
    "control_plane/api/approval_registration.py": f"""
IMAGES = {shadow7_check.IMAGES}
""" + """
One = ApprovalRegistration
REGISTERED = {'ENG-X-1': One(commit='c', first_record='docs/X/records/obs1a.jsonl',
    state='docs/X/rows/obs1a.json', request='docs/X/decisions/obs1.request',
    valid_for_seconds=86400, images={
        'network.scan': IMAGES['cyberorch/nmap:local'],
        'network.recon': IMAGES['cyberorch/nmap:local'],
        'dns.resolve': IMAGES['cyberorch/dnsx:local'],
        'web.get': IMAGES['cyberorch/nmap:local'],
        'http.fingerprint': IMAGES['cyberorch/whatweb:local']},
    dns_server='10.92.0.3', dns_network_allowlist=('10.92.0.0/29',),
    web_tool_network='10.92.0.8/29', web_target_network='10.82.0.0/24')}
"""}

#: What a new process of a checkout says of its own registrations. ``approval_problems`` is what a
#: launch asks. It cannot know which file the rows or the request are in, which image is the right
#: one, or that a day is what was decided: those are asked here.
ASK = """
import json, re, sys
sys.path.insert(0, '.')
from pathlib import PurePosixPath as P
from control_plane.api import approval_document as d, approval_registration as a
from scripts import run_shadow as r
from scripts.shadow_lab.shadow7_check import IMAGES
problems = [f'{code}: {why}' for code, why in r.approval_problems(r.registered())]
for name, one in a.REGISTERED.items():
    first = P(one.first_record)
    n, top = re.sub('[a-z]$', '', first.stem), first.parent.parent
    for what, is_, wanted in (
            ('state', one.state, f'{top}/rows/{first.stem}.json'),
            ('request', one.request, f'{top}/decisions/{n}.request'),
            ('valid_for_seconds', one.valid_for_seconds, 24 * 3600),
            ('images', dict(one.images), {x: IMAGES[d._image_ref(x)] for x in one.images})):
        if is_ != wanted:
            problems.append(f'{name}: {what} is {is_}')
print(json.dumps({'files': [a.__file__, r.__file__], 'problems': problems,
                  'registered': repr(dict(a.REGISTERED)),
                  'ledger_approvals': r.REGISTERED_LEDGER_APPROVALS,
                  'signers': (d.REPO_ROOT / d.ALLOWED_SIGNERS).exists()}))
"""


def _new():
    """What the change adds: the empty registration ``tests/conftest.py`` gives."""
    assert hasattr(conftest, "NO_APPROVALS"), "not there before the change"
    return conftest.NO_APPROVALS


def _asked(root=REPO):
    done = subprocess.run([sys.executable, "-B", "-c", ASK], cwd=root, capture_output=True,
                          text=True, check=False, env={"PATH": os.environ["PATH"]})
    assert done.returncode == 0, done.stderr[-2000:]
    found = json.loads(done.stdout)
    assert all(Path(name).is_relative_to(root) for name in found["files"]), found["files"]
    return found


def _problems(root=REPO):
    return _asked(root)["problems"]


def test_I1_a_test_sees_no_registration():
    nothing = _new()
    assert approval_registration.REGISTERED is nothing and dict(nothing) == {}


def test_I2_a_test_that_asks_sees_the_programs_own(approvals_as_registered):
    nothing = _new()
    assert approval_registration.REGISTERED is not nothing
    assert repr(dict(approval_registration.REGISTERED)) == _asked()["registered"]


def test_I3_who_asks_is_a_closed_list():
    _new()
    asks, defines = set(), set()
    for path in sorted((REPO / "tests").rglob("*.py")):
        source, name = path.read_text(), path.relative_to(REPO).as_posix()
        if FIXTURE not in source:
            continue
        for node in ast.walk(ast.parse(source)):
            if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
                if node.name == FIXTURE:
                    defines.add(name)
                if FIXTURE in [arg.arg for arg in node.args.args + node.args.kwonlyargs]:
                    asks.add((name, node.name))
            elif isinstance(node, ast.Call) and FIXTURE in [
                    arg.value for arg in node.args if isinstance(arg, ast.Constant)]:
                asks.add((name, ast.unparse(node)))      # usefixtures, getfixturevalue
    assert asks == EXEMPT and defines == {"tests/conftest.py"}


def test_I4_the_program_has_nothing_that_turns_it_on():
    _new()
    files = [path for top in SHIPPED for path in (REPO / top).rglob("*.py")
             if not path.name.startswith("mutations_")]
    assert len(files) > 100
    for path in files:
        source = path.read_text()
        for word in (FIXTURE, "NO_APPROVALS", "_no_approvals_are_registered"):
            assert word not in source, (path, word)
        if "REGISTERED" not in source:
            continue
        for node in ast.walk(ast.parse(source)):
            targets = (node.targets if isinstance(node, ast.Assign) else
                       [node.target] if isinstance(node, ast.AnnAssign | ast.AugAssign) else [])
            assert "REGISTERED" not in [getattr(one, "attr", None) for one in targets], path
            assert not (isinstance(node, ast.Call) and getattr(node.func, "id", "") == "setattr"
                        and "REGISTERED" in [getattr(arg, "value", None) for arg in node.args])
    # the isolation itself asks who asks, and nothing else
    source = (REPO / "tests/conftest.py").read_text()
    (fixture,) = [node for node in ast.parse(source).body
                  if getattr(node, "name", "") == "_no_approvals_are_registered"]
    assert "environ" not in ast.unparse(fixture) and "getoption" not in ast.unparse(fixture)


def test_I5_nothing_is_registered_by_default(approvals_as_registered):
    _new()
    # the seventh laboratory shadow's registration (plan item 314); restored when it is emptied
    names = ["ENG-SHADOW-LAB-7-1", "ENG-SHADOW-LAB-7-2", "ENG-SHADOW-LAB-7-3"]
    assert sorted(approval_registration.REGISTERED) == names
    found = _asked()
    assert found["registered"] == repr(dict(approval_registration.REGISTERED))
    assert (found["ledger_approvals"], found["signers"]) == (True, True)


def test_I6_the_programs_two_registrations_agree():
    _new()
    assert _problems() == []


@pytest.fixture
def copy(tmp_path):
    """This checkout's tree with two files of its own; every other one is a link."""
    def links(source, target, real):
        target.mkdir()
        for one in source.iterdir():
            if one.name in real:
                if isinstance(real[one.name], dict):
                    links(one, target / one.name, real[one.name])
            elif one.name != "__pycache__":
                (target / one.name).symlink_to(one)

    root = tmp_path / "copy"
    links(REPO, root, {"scripts": {"run_shadow.py": 1},
                       "control_plane": {"api": {"approval_registration.py": 1}}})

    def write(old="", new=""):
        assert not old or sum(text.count(old) for text in EXAMPLE.values()) == 1, old
        for name, text in EXAMPLE.items():
            (root / name).write_text((REPO / name).read_text() + text.replace(old, new)
                                     if old else (REPO / name).read_text() + text)
        return root
    return write


def test_I7_as_it_is(copy):
    _new()
    assert _problems(copy()) == []


@pytest.mark.parametrize("what", WRONG)
def test_I7_one_wrong_value(what, copy):
    _new()
    assert len(_problems(copy(*WRONG[what]))) > 0
