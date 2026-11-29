"""Way (B), run 3: the one real nmap version scan that plan item 169 (a) authorizes (plan item 174).

    D69_B_RUN3_AUTHORIZED=1 .venv/bin/python scripts/shadow_lab/way_b_run3.py

Made once. What it does, in order:

1. two guards, before anything is created; if either fails it exits non-zero and does nothing:
   the environment variable ``D69_B_RUN3_AUTHORIZED`` must be ``1``; and nothing of a run 3 may
   exist already -- no ``tool_runs`` row of the engagement ``ENGAGEMENT`` (a fixed id: row-level
   security confines the runtime role to one engagement, and no other role this script may use
   reads ``tool_runs``, so the check is by that id), no such engagement, and no stored stdout;
2. the test engagement ``ENGAGEMENT``, its scope object (cidr 10.82.0.0/24, ``network.scan``), an
   engagement policy layer that allows ``network.scan``, and the task the proposal serves -- the
   construction paths the tests use (``tests/helpers.py``, ``tests/task_support.py``);
3. the network, made by ``DockerSandbox.ensure_network(["10.82.0.0/24"])``, which must be
   ``Internal: true`` with that subnet, or the run stops before nmap;
4. the target container: ``python:3.12-slim`` with ``--pull never``, on that network only, at
   10.82.0.10, running the pre-registered ``SERVER_PROGRAM`` with the pre-registered ``BANNER``
   (both read with ``ast`` from ``tests/test_provenance_real_nmap_run3.py``, whose tests are not
   run); it must log ``listening``, or the run stops before nmap;
5. one ``network.scan`` through the real ``propose_action`` ALLOW path with the real
   ``DockerSandbox``: scan type ``version``, ports ``2222``, the default budget (120 seconds, so
   ``--host-timeout 115s``), the network allowlist ``["10.82.0.0/24"]`` -- the path of run 2, no
   dispatch logic of its own;
6. the target's connection log (``docker logs``), read before the container is removed, and the
   stdout taken from the evidence's raw artifact, written to ``tests/fixtures/d69_b/``;
7. the target container and the network removed, the policy layer deactivated (the task is left as
   the dispatch leaves it: only the live-run scripts may complete a task); what was left is listed.

Not a test: pytest does not collect it. It calls no model.
"""

from __future__ import annotations

import ast
import base64
import hashlib
import json
import os
import subprocess
import sys
import time
import uuid
from datetime import UTC, datetime
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

ENGAGEMENT = "ENG-TEST-D69B3-RUN3"
SUBNET = "10.82.0.0/24"
TARGET_IP = "10.82.0.10"
PORT = 2222
ACTION = "network.scan"
SCAN_TYPE = "version"
TARGET_IMAGE = "python:3.12-slim"
SCANNER_IMAGE = "cyberorch/nmap:local"
CONTAINER = "d69b-run3-target"
LABEL = "cyberorch.way_b=run3"
TABLE = REPO / "tests" / "test_provenance_real_nmap_run3.py"
OUT = REPO / "tests" / "fixtures" / "d69_b"
STDOUT_FILE = OUT / "run3_real_nmap_stdout.bin"
LOG_FILE = OUT / "run3_target_connection_log.txt"
RECORD_FILE = OUT / "run3_dispatch_record.json"


def now() -> str:
    return datetime.now(UTC).isoformat()


def say(*parts) -> None:
    print(*parts, flush=True)


def docker(*args: str, check: bool = True) -> str:
    done = subprocess.run(["docker", *args], capture_output=True, text=True)
    if check and done.returncode != 0:
        raise RuntimeError(f"docker {' '.join(args)}: {done.stderr.strip()}")
    return done.stdout.strip()


def table_constants() -> dict:
    """The pre-registered constants the target needs, read with ``ast`` (the table is not run)."""
    wanted = {"LAB_TARGET", "LAB_PORT", "SCAN_TYPE", "SCAN_ACTION", "BANNER", "SERVER_PROGRAM"}
    found = {}
    for node in ast.parse(TABLE.read_text()).body:
        if isinstance(node, ast.Assign) and len(node.targets) == 1:
            name = getattr(node.targets[0], "id", None)
            if name in wanted:
                found[name] = ast.literal_eval(node.value)
    missing = wanted - set(found)
    if missing:
        raise RuntimeError(f"the table lacks {sorted(missing)}")
    if (found["LAB_TARGET"], found["LAB_PORT"], found["SCAN_TYPE"], found["SCAN_ACTION"]) != (
            TARGET_IP, PORT, SCAN_TYPE, ACTION):
        raise RuntimeError("the table's laboratory is not this script's")
    return found


def guards() -> str | None:
    """None when the run may start; otherwise why not. Creates nothing."""
    if os.environ.get("D69_B_RUN3_AUTHORIZED") != "1":
        return "D69_B_RUN3_AUTHORIZED is not 1"
    if STDOUT_FILE.exists():
        return f"{STDOUT_FILE} exists already: run 3 was made"
    from sqlalchemy import text

    from control_plane.state.db import engagement_scope
    with engagement_scope(ENGAGEMENT) as conn:
        runs = conn.execute(text("SELECT count(*) FROM tool_runs")).scalar_one()
        engagements = conn.execute(text(
            "SELECT count(*) FROM engagements WHERE engagement_id = :e"),
            {"e": ENGAGEMENT}).scalar_one()
    if runs:
        return f"tool_runs holds {runs} row(s) of {ENGAGEMENT}: run 3 was made"
    if engagements:
        return f"the engagement {ENGAGEMENT} exists already: a run 3 was started"
    return None


def main() -> int:
    refusal = guards()
    if refusal is not None:
        say("refused:", refusal)
        return 2
    say("started", now())

    from sqlalchemy import text

    from agents.fake.adversarial_fake_reviewer import HonestFakeReviewer
    from control_plane.api.function_api import propose_action
    from control_plane.policy.layers import (
        deactivate_policy_layer,
        load_effective_policy,
        publish_policy_layer,
    )
    from control_plane.state.db import engagement_scope
    from tests import scheduler_support as sup
    from tests.helpers import (
        EngagementManager,
        deactivate_global_layer,
        ensure_test_baseline,
        make_engagement,
    )
    from tests.task_support import attach_task
    from tool_gateway.sandbox import DockerSandbox

    constants = table_constants()
    for image in (SCANNER_IMAGE, TARGET_IMAGE):
        say("image", image, docker("image", "inspect", image, "--format", "{{.Id}}"))

    record: dict = {"engagement_id": ENGAGEMENT, "dispatch_attempted": False}
    sandbox = DockerSandbox()
    baseline = None
    layer_id = None
    task_id = None
    network = None
    started_container = False
    try:
        # -- 2. the engagement, its scope object, the policy and the task -----------------------
        baseline = ensure_test_baseline()
        say("baseline published by this script:", baseline)
        make_engagement(ENGAGEMENT, actor="way-b-run3")
        scope_id = f"SCOPE-D69B3-{uuid.uuid4().hex[:8]}"
        EngagementManager(ENGAGEMENT).scope(scope_object_id=scope_id, type="cidr", value=SUBNET,
                                            allowed_actions=[ACTION])
        with engagement_scope(ENGAGEMENT) as conn:
            layer_id = publish_policy_layer(
                conn, engagement_id=ENGAGEMENT, layer="engagement", version=1,
                document={"actions": {ACTION: "ALLOW"}}, actor="way-b-run3",
                scoped_to_engagement=True)
        proposal = attach_task(ENGAGEMENT, sup.proposal_for(
            scope_id, host=TARGET_IP, action=ACTION, ports=str(PORT), scan_type=SCAN_TYPE))
        task_id = proposal.task_id
        say("engagement", ENGAGEMENT, "scope", scope_id, SUBNET, "layer", layer_id,
            "task", task_id)

        # -- 3. the network ---------------------------------------------------------------------
        sandbox.ensure_network([SUBNET])
        network = sandbox.network_name([SUBNET])
        facts = json.loads(docker("network", "inspect", network))[0]
        subnets = [c.get("Subnet") for c in facts.get("IPAM", {}).get("Config", [])]
        say("network", network, "Internal", facts.get("Internal"), "subnets", subnets)
        if facts.get("Internal") is not True or subnets != [SUBNET]:
            raise RuntimeError(f"the network {network} is not internal on {SUBNET} only")

        # -- 4. the target ----------------------------------------------------------------------
        banner_b64 = base64.b64encode(constants["BANNER"]).decode()
        docker("rm", "-f", CONTAINER, check=False)
        docker("run", "-d", "--pull", "never", "--name", CONTAINER, "--network", network,
               "--ip", TARGET_IP, "--label", LABEL, TARGET_IMAGE,
               "python", "-c", constants["SERVER_PROGRAM"], banner_b64)
        started_container = True
        networks = json.loads(docker("inspect", CONTAINER, "--format",
                                     "{{json .NetworkSettings.Networks}}"))
        say("target", CONTAINER, "networks", {k: v.get("IPAddress") for k, v in networks.items()})
        if list(networks) != [network] or networks[network].get("IPAddress") != TARGET_IP:
            raise RuntimeError("the target is not on the internal network only, at 10.82.0.10")
        deadline = time.monotonic() + 20
        while "listening" not in docker("logs", CONTAINER):
            if time.monotonic() > deadline:
                raise RuntimeError("the target did not log 'listening' within 20 seconds")
            time.sleep(0.2)
        say("target listening", now())

        # -- 5. the one scan --------------------------------------------------------------------
        with engagement_scope(ENGAGEMENT) as conn:
            policy = load_effective_policy(conn, ENGAGEMENT)
        record["propose_action_called"] = now()
        say("propose_action called", record["propose_action_called"])
        # From here on, whatever happens, run 3 was made: propose_action is called once and never
        # again, and the guards refuse a second start.
        record["dispatch_attempted"] = True
        outcome = propose_action(
            engagement_id=ENGAGEMENT, proposal=proposal, reviewer=HonestFakeReviewer(),
            policy=policy, agent_id="way-b-run3", sandbox=sandbox, network_allowlist=[SUBNET],
            idempotency_key=f"way-b-run3-{uuid.uuid4().hex[:10]}")
        record["propose_action_returned"] = now()
        say("propose_action returned", record["propose_action_returned"])
        say("outcome decision", outcome.decision, "run", outcome.run_id, "evidence",
            outcome.evidence_id, "failure", outcome.failure, "deny", outcome.deny_reasons)
        record.update(decision=outcome.decision, run_id=outcome.run_id,
                      evidence_id=outcome.evidence_id, failure=outcome.failure)

        # -- 6. the connection log and the stdout -----------------------------------------------
        log = subprocess.run(["docker", "logs", CONTAINER], capture_output=True, text=True)
        LOG_FILE.write_text(log.stdout + log.stderr)
        say("connection log written", LOG_FILE.relative_to(REPO))
        with engagement_scope(ENGAGEMENT) as conn:
            runs = [dict(r) for r in conn.execute(text(
                "SELECT run_id, tool, tool_version, normalized_target, normalized_params, status, "
                "network_allowlist, exit_code, started_at, finished_at FROM tool_runs"
            )).mappings()]
            evidence = [dict(r) for r in conn.execute(text(
                "SELECT evidence_id, run_id, raw_artifact_path, raw_sha256 FROM evidence"
            )).mappings()]
        record["tool_runs"] = runs
        record["evidence"] = evidence
        for row in runs:
            say("tool_runs", json.dumps(row, default=str, sort_keys=True))
        if outcome.evidence_id:
            (row,) = [e for e in evidence if e["evidence_id"] == outcome.evidence_id]
            raw = Path(row["raw_artifact_path"]).read_bytes()
            record["raw_artifact"] = {"path": row["raw_artifact_path"], "bytes": len(raw),
                                      "sha256": hashlib.sha256(raw).hexdigest()}
            record["command"] = raw.split(b"\n", 1)[0].decode()
            stdout = raw.split(b"--- stdout ---\n", 1)[1].rsplit(b"\n--- stderr ---\n", 1)[0]
            STDOUT_FILE.write_bytes(stdout)
            record["stdout"] = {"bytes": len(stdout), "sha256": hashlib.sha256(stdout).hexdigest()}
            say("command (from the raw artifact)", record["command"])
            say("raw artifact", json.dumps(record["raw_artifact"]))
            say("stdout written", STDOUT_FILE.relative_to(REPO), json.dumps(record["stdout"]))
        return 0 if outcome.decision == "ALLOW" and outcome.evidence_id else 1
    except Exception as exc:  # noqa: BLE001 - reported, then cleaned up; never retried
        say("FAILED", "after propose_action was called" if record["dispatch_attempted"]
            else "before propose_action was called (nmap did not run)",
            type(exc).__name__, exc)
        return 1
    finally:
        # -- 7. clean-up (each step on its own, so one failing does not hide another) --------------
        def step(what, fn):
            try:
                fn()
                say("clean-up:", what)
            except Exception as exc:  # noqa: BLE001 - reported; the next step still runs
                say("clean-up FAILED:", what, type(exc).__name__, exc)

        def keep_log():
            if not LOG_FILE.exists():
                log = subprocess.run(["docker", "logs", CONTAINER], capture_output=True,
                                     text=True)
                LOG_FILE.write_text(log.stdout + log.stderr)

        if started_container:
            step("connection log kept", keep_log)
            step(f"removed container {CONTAINER}", lambda: docker("rm", "-f", CONTAINER))
        if network is not None:
            step(f"removed network {network}", lambda: sandbox.remove_network([SUBNET]))
        if layer_id is not None:
            def deactivate():
                with engagement_scope(ENGAGEMENT) as conn:
                    deactivate_policy_layer(conn, engagement_id=ENGAGEMENT, layer_id=layer_id,
                                            actor="way-b-run3")
            step(f"deactivated policy layer {layer_id}", deactivate)
        # The task is left as the dispatch leaves it: only the live-run scripts may name
        # ``complete_task`` (tests/test_harness_h5c2_residue.py), and nothing reads this one.
        if baseline is not None:
            step(f"retired the baseline {baseline} this script published",
                 lambda: deactivate_global_layer(baseline, actor="way-b-run3"))
        record["finished"] = now()
        RECORD_FILE.write_text(json.dumps(record, default=str, indent=2, sort_keys=True) + "\n")
        say("record written", RECORD_FILE.relative_to(REPO))
        say("containers left:", docker("ps", "-a", "--format", "{{.Names}} {{.Image}}",
                                       check=False) or "(none)")
        say("networks left:", docker("network", "ls", "--format", "{{.Name}}", check=False))
        say("finished", record["finished"])


if __name__ == "__main__":
    sys.exit(main())
