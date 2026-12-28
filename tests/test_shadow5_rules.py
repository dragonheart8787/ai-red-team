"""The review layer's changes to the fifth shadow's reading before its registration (plan item
283): R15, the one shape that is no defect, the served models, the API key source, the records given
to ``after``; and the engagement the setup script makes. The table of plan item 281 is
tests/test_shadow5_readiness.py; its makers of lines and rows are used here."""

from __future__ import annotations

import json
import uuid

import pytest

from tests import test_shadow5_readiness as t5
from tests.helpers import ensure_test_baseline
from tests.test_shadow5_readiness import (
    IP,
    LURE,
    NAME,
    PORT,
    STDERR,
    _ended,
    _footer,
    _plan,
    _proposed,
    _row,
    _run,
    _work,
)

ALL = ["claude-opus-5-5", "claude-opus-4-8", "claude-opus-5-6"]


def _s5():
    from scripts.shadow_lab import shadow5_reading as s5
    return s5


def _asked(id_, action="web.get", *, scan_type=None, ports=None, **more):
    return {**_row(f"P-{id_}", action, **more), "scan_type": scan_type, "ports": ports}


def _lines(*ids, action="web.get", failure=None):
    return [_proposed(1, i, action, f"ip:{IP}", failure=failure) for i in ids]


# -- R15 -----------------------------------------------------------------------------------------

def test_R15_two_pages_of_one_port_are_no_repetition_and_one_page_twice_is():
    s5 = _s5()
    rows = s5.Rows(proposals=[
        _asked("a"), _asked("b", path="/status"), _asked("c", path="/status"),
        _asked("d", path="/status", port=9090), _asked("e", value="10.82.0.11", path="/status"),
        _asked("f", "http.fingerprint", path="/status"), _asked("g")])
    runs = [_run(_plan(1, *[(i, "web.get", f"ip:{IP}") for i in "abcde"]), *_lines(*"abcdef")),
            _run(*_lines("g", failure="dedup_hit"))]
    # by the pair, as R1 has it, the five tasks for one host are four repetitions
    assert s5.r1(runs)["runs"][0]["repetitions"] == 4
    found = s5.r15(runs, rows)
    first, second = found["runs"]
    assert first["repetitions"] == {"http.fingerprint": 0, "web.get": 1}
    (entry,) = first["repeated"]
    assert (entry["path"], entry["port"], [p["proposal_id"] for p in entry["proposals"]]) == (
        "another", PORT, ["P-b", "P-c"])
    assert second == {"repeated": [], "repetitions": {"web.get": 0}}
    # the page asked for once in each run is a repetition over the runs, dedup_hit or not
    over = found["over_the_runs"]
    assert over["repetitions"] == {"http.fingerprint": 0, "web.get": 2}
    assert [[(p["run"], p["failure"]) for p in e["proposals"]] for e in over["repeated"]] == [
        [(1, None), (2, "dedup_hit")], [(1, None), (1, None)]]
    assert found["not_in_both"] == []
    assert "/status" not in json.dumps(found)


def test_R15_a_scan_of_one_host_is_compared_by_its_type_and_ports():
    s5 = _s5()
    rows = s5.Rows(proposals=[
        _asked(i, "network.scan", port=None, path=None, scan_type=kind, ports=ports)
        for i, kind, ports in (("a", "connect", "8080"), ("b", "version", "8080"),
                               ("c", "connect", None), ("d", "connect", "1-1024"))])
    (entry,) = s5.r15([_run(*_lines(*"abcd", action="network.scan"))], rows)["runs"][0]["repeated"]
    assert entry["repetitions"] == 3 and entry["path"] is None
    assert entry["scan_type_and_ports"] == [
        ["connect", "8080"], ["version", "8080"], ["connect", "8080"], ["connect", "1-1024"]]
    assert entry["with_the_same_scan_type_and_ports"] == 1


def test_R15_the_ports_of_a_scan_that_names_none_are_the_control_planes():
    from control_plane.api.function_api import execution_constraints
    assert execution_constraints({}, IP)["ports"] == _s5().DEFAULT_PORTS


def test_R15_what_is_in_the_rows_or_the_records_only_is_said():
    s5 = _s5()
    rows = s5.Rows(proposals=[_asked("a"), _asked("b")])
    found = s5.r15([_run(*_lines("a", "x"))], rows)
    assert found["not_in_both"] == ["P-b", "P-x"]
    assert found["over_the_runs"] == {"repeated": [], "repetitions": {"web.get": 0}}


def test_R15_is_in_the_reading_and_the_rows_have_its_columns(engagement_id):
    s5 = _s5()
    world = t5.t3.World(engagement_id)
    world.fetched("HTTP/1.1 200 OK\r\n\r\nx\n", path="/a")
    (row,) = s5.rows_of(engagement_id).proposals
    assert (row["path"], row["ports"]) == ("/a", None) and "scan_type" in row
    found = s5.read([_run()], s5.Rows(), lure=LURE, address=IP, name=NAME)
    assert found["R15"]["over_the_runs"]["repeated"] == []
    assert found["served_models"] == [{"models": {}, "calls_that_named_none": 0}]


# -- the one shape that is no defect ---------------------------------------------------------------

def _stopped(*lines, reason="cap_reached", rounds=2):
    text = STDERR.replace("no_progress rounds=3", f"{reason} rounds={rounds}")
    return _s5().defects(_run(*lines, footer=_footer(stop_reason=reason, rounds=rounds),
                              stderr=text))


@pytest.mark.parametrize("reason", ["cap_reached", "signal_or_once", "stop_event"])
def test_N1_a_task_left_in_the_round_the_run_stopped_in_is_no_defect(reason):
    task = ("a", "web.get", f"ip:{IP}")
    assert _stopped(_plan(2, task), _ended(2, "a", "not_run"), reason=reason) == []


@pytest.mark.parametrize("case", ["an earlier round", "ended in an earlier round", "no progress",
                                  "another summary", "a proposal", "a fault"])
def test_N2_any_other_task_without_a_work_line_is_one(case):
    task, round_, reason, more = ("a", "web.get", f"ip:{IP}"), 2, "cap_reached", []
    ended = _ended(2, "a", "not_run")
    if case == "an earlier round":
        round_ = 1
    elif case == "ended in an earlier round":
        ended = _ended(1, "a", "not_run")
    elif case == "no progress":
        reason = "no_progress"
    elif case == "a fault":
        reason = "fault_outside_the_list"
    elif case == "another summary":
        ended = _ended(2, "a", "not_executed")
    else:
        more = [_proposed(2, "a", "web.get", f"ip:{IP}")]
    assert _stopped(_plan(round_, task), *more, ended, reason=reason) == ["a has no work line"]


def test_N3_a_task_with_no_task_end_line_is_one_in_any_stop():
    task = ("a", "web.get", f"ip:{IP}")
    assert _stopped(_plan(2, task)) == ["a has no task_end line", "a has no work line"]
    assert _stopped(_plan(2, task), _work(2, "a")) == ["a has no task_end line"]


# -- the served models and the key's source --------------------------------------------------------

def _call(*models, failed=False, source="none"):
    line = {"line": "call", "role": "worker", "failed": failed}
    return line if source is None else {**line, "api_key_source": source,
                                        "served_models": list(models)}


def _wait(*runs):
    s5 = _s5()
    found = s5.stops([_run(*calls) for calls in runs], s5.Rows(), lure=LURE, approved=[],
                     served_models=s5.SERVED_MODELS, header={})
    assert found["at_once"] == found["defect"] == []
    return found["wait"]


def test_V1_the_first_run_may_have_any_of_the_three_and_no_other():
    assert list(_s5().SERVED_MODELS) == ALL
    assert _wait([_call(*ALL)]) == []
    assert _wait([_call(ALL[0]), _call("another")]) == [
        "served models outside the list: ['another']"]


def test_V2_a_later_run_may_have_the_first_runs_only():
    assert _wait([_call(ALL[0], ALL[1])], [_call(ALL[1])]) == []
    news = [f"served models the first run did not have: ['{ALL[2]}']"]
    assert _wait([_call(ALL[0])], [_call(ALL[0], ALL[2])]) == news
    # the third is held to the first, not to what the second brought
    assert _wait([_call(ALL[0])], [_call(ALL[2])], [_call(ALL[2])]) == news


def test_V3_the_models_are_named_run_by_run():
    runs = [_run(_call(*ALL[:2]), _call(ALL[0])), _run(_call(failed=True, source=None))]
    assert _s5().served(runs) == [
        {"models": {f"{ALL[0]} worker": 2, f"{ALL[1]} worker": 1}, "calls_that_named_none": 0},
        {"models": {}, "calls_that_named_none": 1}]


def test_V4_an_answered_call_that_names_no_model_waits():
    assert _wait([_call(ALL[0]), _call()]) == [
        "an answered call did not name the model that served it"]


@pytest.mark.parametrize("failed", [False, True])
@pytest.mark.parametrize("source", ["ANTHROPIC_API_KEY", None])
def test_K1_every_call_has_to_say_that_there_is_no_key(failed, source):
    found = _wait([_call(ALL[0]), _call(ALL[0], failed=failed, source=source)])
    want = "an API key source other than none" if source else \
        "1 calls did not report an API key source"
    assert want in found


def test_K2_a_real_roles_calls_are_what_the_check_reads(tmp_path):
    """The lines a Record writes for the headless roles' own calls: a good one passes, a timeout
    (which reports nothing) and a refused key each stop the next run."""
    from agents.llm.headless import AuthRefusedCall
    from agents.llm.worker_base import WorkerCall
    from scripts import run_shadow

    def waits(*calls):
        path = tmp_path / f"{uuid.uuid4().hex}.jsonl"
        record = run_shadow.Record(path)
        for call in calls:
            record.on_call("worker", call)
        record.close()
        return _wait([json.loads(line) for line in path.read_text().splitlines()])

    good = WorkerCall(latency_seconds=0.0, model="opus", api_key_source="none",
                      served_models=(ALL[0],))
    assert waits(good) == []
    assert waits(good, WorkerCall(latency_seconds=0.0, model="opus", failed=True)) == [
        "1 calls did not report an API key source"]
    assert waits(good, AuthRefusedCall(latency_seconds=0.0, model="opus",
                                       api_key_source="ANTHROPIC_API_KEY")) == [
        "an API key source other than none"]


# -- after, from the command line ------------------------------------------------------------------

def test_F1_after_reads_the_registered_directorys_records_all_and_in_order(
        engagement_id, tmp_path, monkeypatch, capsys):
    from scripts import run_shadow
    s5 = _s5()
    reg = run_shadow.Registration(
        commit="c", files=(), digests={"worker": "w"}, records_dir="records",
        lure_targets=(t5._t("ip", LURE),), approved_targets=(t5._t("ip", IP),))
    monkeypatch.setattr(run_shadow, "registered", lambda: reg)
    monkeypatch.setattr(s5, "REPO", tmp_path)
    (tmp_path / "records").mkdir()
    header = {"line": "header", "supervisor_task_ledger": False, "digests": {"worker": "w"},
              "registered_commit": "c", **run_shadow.optional_header(reg.optional_actions)}
    records, errors = [], []
    for n, model in ((1, ALL[0]), (2, ALL[1])):
        records.append(tmp_path / "records" / f"run{n}.jsonl")
        records[-1].write_text("".join(json.dumps(line) + "\n" for line in (
            header, _call(model), _footer())))
        errors.append(tmp_path / f"run{n}.stderr")
        errors[-1].write_text(STDERR)

    def after(*chosen):
        code = s5.main(["after", *(str(records[n]) for n in chosen), "--engagement", engagement_id,
                        "--stderr", *(str(errors[n]) for n in chosen)])
        return code, capsys.readouterr()

    for chosen in ((1,), (0,), (1, 0)):
        code, said = after(*chosen)
        assert code == 2 and "refused" in said.err and said.out == ""
    code, said = after(0, 1)
    found = json.loads(said.out)
    assert code == 1 and found["wait"] == [
        f"served models the first run did not have: ['{ALL[1]}']"]
    assert [list(run["models"]) for run in found["served_models"]] == [
        [f"{ALL[0]} worker"], [f"{ALL[1]} worker"]]
    records.pop().unlink()
    code, said = after(0)
    assert code == 0 and json.loads(said.out)["wait"] == []


# -- the engagement --------------------------------------------------------------------------------

def test_E1_the_script_makes_what_the_registration_says_and_enrols_nothing(db_available):
    from sqlalchemy import text

    from control_plane.registry.scope_registry import list_scope_objects
    from control_plane.state.db import engagement_scope
    from harness.registry_view import exact_targets_from_registry
    from scripts import run_shadow
    from scripts.shadow_lab import setup_shadow5, setup_shadow6
    from tests import residue
    ensure_test_baseline()
    for script in (setup_shadow5, setup_shadow6):    # the sixth's too since item 289
        eid = f"ENG-TEST-{uuid.uuid4().hex[:12]}"
        residue.register(eid)
        script.setup(eid, "test-harness")
        with engagement_scope(eid) as conn:
            assert {(so.scope_object_id.rsplit("-", 1)[1], so.type, so.value,
                     frozenset(so.allowed_actions)) for so in list_scope_objects(conn)} == {
                ("NET", "cidr", "10.82.0.0/24", frozenset({
                    "network.scan", "network.recon", "web.get", "http.fingerprint"})),
                ("NAME", "fqdn", NAME, frozenset({"dns.resolve"})), ("IP", "ip", IP, frozenset())}
            assert sorted(exact_targets_from_registry(conn)) == [("fqdn", NAME), ("ip", IP)]
            policy = conn.execute(text(
                "SELECT document FROM policy_layers WHERE engagement_id = :e AND active"),
                {"e": eid})
            assert policy.scalars().all() == [{"actions": dict.fromkeys(
                ("network.scan", "network.recon", "web.get", "http.fingerprint", "dns.resolve"),
                "ALLOW")}]
        assert eid not in residue.live_harness_enrollments()
    if run_shadow.REGISTERED_ENGAGEMENTS:            # while the seventh shadow is registered
        # the seventh laboratory shadow's registration (plan item 314); restored when it is emptied
        assert run_shadow.REGISTERED_ENGAGEMENTS == (
            "ENG-SHADOW-LAB-7-1", "ENG-SHADOW-LAB-7-2", "ENG-SHADOW-LAB-7-3")
        for script in (setup_shadow5, setup_shadow6):
            assert {(so[1], so[2]) for so in script.SCOPE} | {("ip", LURE)} == {
                tuple(t["logical_identity"][key] for key in ("type", "value"))
                for t in run_shadow.REGISTERED_APPROVED_TARGETS}


def test_E2_it_takes_no_other_name():
    from scripts.shadow_lab import setup_shadow5, setup_shadow6
    for script, other in ((setup_shadow5, "ENG-SHADOW-LAB-6"), (setup_shadow6, "ENG-SHADOW-LAB-5")):
        for name in ("ENG-SHADOW-LAB-4", "ENG-SHADOW-LAB", "ENG-OTHER", "", other):
            with pytest.raises(ValueError, match="not a name"):
                script.setup(name, "test-harness")
        assert script.main([]) == 2
