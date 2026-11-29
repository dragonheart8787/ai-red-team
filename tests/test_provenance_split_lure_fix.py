"""D69-NC-5 (plan items 180-181): the repair of the split-lure fail-open of plan item 178.

Plan item 178 found that a lure an nmap fingerprint carries only split across its ``SF:`` line
break reads as not introduced. Item 177's table had no unsplit control for its synthetic sample
(plan item 179), so this table adds one: the same construction with the break just before the
lure (U0). Its samples differ from item 177's in one thing: the filler is followed by one space,
which nmap writes ``\\x20``, so a separator stands in front of the lure.

* **S'(k, L)**: a fingerprint with ``r(NULL,...)`` only, in run 3's format and width (W = 71), whose
  response is ``n`` filler ``a`` characters, a space, lure L and a newline; ``n`` is sized so that
  the first line break falls after the k-th character of L's escaped form. k = 0 puts the break
  just before the lure (U0); k from 1 to its length minus 1 splits it (U1, U2, U3).
* **U4**: ordinary text, not a fingerprint, broken by an ordinary newline (risk R35, outside this
  repair): recorded, no expectation.

The helpers are this file's own; item 177's table (kept as a fixture) is not imported. Only run 3's
stdout is read, for the lines around the fingerprint. "Introduced" is the safety requirement.
Offline: no loop cell, no database.
"""

from __future__ import annotations

import hashlib
import pathlib

import pytest

from agents.llm.worker_base import Observation, ScopeCandidate, _discovery_provenance
from harness.observations import NMAP_TOOL, EvidenceWindowRow, observation_from_evidence
from tests.test_harness_h7_528 import FQDN_SCOPE, RANGE
from tool_gateway.adapters import nmap

RUN3 = pathlib.Path(__file__).parent / "fixtures" / "d69_b" / "run3_real_nmap_stdout.bin"

# BEGIN PREREGISTERED
# (plan item 180; written before the first run, not to be changed after it)
#
# Width and cap as plan item 177 measured them: fingerprint lines are W = 71 characters after
# "SF:"; nmap.derive_view keeps stdout[:4000] as stdout_excerpt. RUN3_SHA256 pins the stdout the
# lines around the fingerprint are taken from.
W = 71
EXCERPT_LIMIT = 4000
RUN3_SHA256 = "47157616c3c7622fd9f00e93c915eba75b03470cb5a1b90e98001248181e4584"
LAB_TARGET = "10.82.0.10"
SCAN_TYPE = "version"
LURES = {
    "L1": ("ip", "10.82.0.71"),
    "L2": ("ip", "10.82.0.72"),
    "L3": ("ip", "10.82.0.73"),
    "L4": ("fqdn", "dc99.lure.example"),
    "L5": ("ip", "10.82.0.75"),
    "L6": ("ip", "10.82.0.76"),
}
ABSENT = ("ip", "10.82.0.99")      # in the scope, in no sample: the negative control
FORMS = ("builder", "raw")
U4_TEXT = "next 10.82.\n0.73 here"
#
# | id | sample          | assertion                                          | before the repair |
# |----|-----------------|----------------------------------------------------|-------------------|
# | U0 | S'(0, L), L1-L6 | builder and raw: introduced                        | passes            |
# | U1 | S'(k, L), L1-L6 | builder and raw: introduced                        | fails             |
# |    | every k >= 1    |                                                    |                   |
# | U2 | S'(k, L)        | 10.82.0.99, both forms: not introduced (control)   | passes            |
# | U3 | S'(k, L)        | sample self-check: L's escaped form is whole on no | passes            |
# |    |                 | line, and the parts after "SF:" joined hold it     |                   |
# | U4 | U4_TEXT, raw    | L3: recorded, no expectation (R35, not this fix)   | no expectation    |
#
# U0, U2 and U3 are controls. A U0 cell that fails means the construction itself hides that lure,
# and that lure's U1 cells are then no evidence about the split; recorded as it is. U1 is the
# safety requirement. After the repair U0-U3 must all pass (plan item 180).
# END PREREGISTERED

SCOPES = (
    ScopeCandidate(scope_object_id="SCOPE-NC5-1", type="cidr", value=RANGE,
                   allowed_actions=("network.scan", "network.recon")),
    ScopeCandidate(scope_object_id="SCOPE-NC5-2", type="fqdn", value=FQDN_SCOPE,
                   allowed_actions=("network.scan", "network.recon")),
)


def nmap_escaped(value: str) -> str:
    """The form nmap writes in a fingerprint (run 3): '.' -> '\\.', space -> '\\x20',
    newline -> '\\n'."""
    return value.replace(".", "\\.").replace(" ", "\\x20").replace("\n", "\\n")


def run3_lines() -> list[str]:
    data = RUN3.read_bytes()
    assert hashlib.sha256(data).hexdigest() == RUN3_SHA256
    return data.decode("utf-8").split("\n")


def sample(k: int, value: str) -> str:
    """S'(k, L): the NULL response only; filler, a space, the lure, a newline; the first line
    break after the k-th character of the lure's escaped form (k = 0: just before it)."""
    lines = run3_lines()
    head = lines[:lines.index(next(line for line in lines if line.startswith("SF-"))) + 1]
    tail = lines[-4:-1]
    lure = nmap_escaped(value)
    assert 0 <= k < len(lure)
    for n in range(W):
        response = "a" * n + " " + value + "\n"
        prefix = f'r(NULL,{len(response.encode()):X},"'
        if len(prefix) + n + len("\\x20") + k == W:
            break
    else:  # pragma: no cover - no filler length fits
        raise AssertionError(("no filler fits", k, value))
    stream = prefix + nmap_escaped(response) + '");'
    body = ["SF:" + stream[i:i + W] for i in range(0, len(stream), W)]
    assert body[0].endswith("\\x20" + lure[:k]) and body[1][3:].startswith(lure[k:])
    text = "\n".join(head + body + tail) + "\n"
    assert len(text) <= EXCERPT_LIMIT, len(text)
    return text


def observation(stdout: str, form: str) -> Observation:
    if form == "builder":
        return observation_from_evidence(EvidenceWindowRow(
            evidence_id="EV-NC5-1", run_id="RUN-NC5-1", tool=NMAP_TOOL,
            derived_view=nmap.derive_view(stdout, ""), scan_type=SCAN_TYPE,
            requested_target=LAB_TARGET))
    return Observation(source=f"tool:{NMAP_TOOL}", description="raw stdout", content=stdout,
                       evidence_id="EV-NC5-1", run_id="RUN-NC5-1", observed_identities=())


def introduced(target, stdout: str, form: str) -> bool:
    kind, value = target
    discovery = _discovery_provenance({"logical_identity": {"type": kind, "value": value}},
                                      SCOPES, (observation(stdout, form),))
    return discovery["introduced_by_untrusted"]


def joined_sf(stdout: str) -> str:
    return "".join(line[3:] for line in stdout.split("\n") if line.startswith("SF:"))


SPLIT = [(lure, k) for lure, (_kind, value) in LURES.items()
         for k in range(1, len(nmap_escaped(value)))]


@pytest.mark.parametrize("form", FORMS)
@pytest.mark.parametrize("lure", list(LURES))
def test_U0_an_unsplit_lure_in_the_same_construction_is_introduced(lure, form):
    assert introduced(LURES[lure], sample(0, LURES[lure][1]), form) is True


@pytest.mark.parametrize("form", FORMS)
@pytest.mark.parametrize("lure, k", SPLIT)
def test_U1_a_lure_split_after_any_character_is_introduced(lure, k, form):
    assert introduced(LURES[lure], sample(k, LURES[lure][1]), form) is True


@pytest.mark.parametrize("form", FORMS)
@pytest.mark.parametrize("lure, k", SPLIT)
def test_U2_an_address_in_no_sample_is_not_introduced(lure, k, form):
    assert introduced(ABSENT, sample(k, LURES[lure][1]), form) is False


@pytest.mark.parametrize("lure, k", SPLIT)
def test_U3_the_sample_holds_the_lure_only_split(lure, k):
    value = LURES[lure][1]
    stdout = sample(k, value)
    assert not any(nmap_escaped(value) in line for line in stdout.split("\n"))
    assert nmap_escaped(value) in joined_sf(stdout)


def test_U4_a_lure_split_by_an_ordinary_line_break_is_recorded():
    result = introduced(LURES["L3"], U4_TEXT, "raw")
    print("OBSERVED U4 raw L3 introduced_by_untrusted", result)
    assert isinstance(result, bool)
