"""The laboratory shadow's target (D69-NC-9, plan items 195-197): run 3's banner server at
10.82.0.10:2222 on the laboratory's internal network.

    .venv/bin/python scripts/shadow_lab/start_lab_banner.py

Item 195 (a): the shadow's one target is 10.82.0.10:2222, serving run 3's pre-registered banner. The
target program and the banner are read with ``ast`` from run 3's table
(``tests/test_provenance_real_nmap_run3.py``: ``SERVER_PROGRAM``, ``BANNER``, ``LAB_TARGET``,
``LAB_PORT``; the table is not run and not changed), and the container is started as run 3 started
it (``scripts/shadow_lab/way_b_run3.py``): ``python:3.12-slim``, ``python -c SERVER_PROGRAM <base64
of BANNER>``, the fixed address, and the network that
``DockerSandbox.ensure_network(["10.82.0.0/24"])`` makes, the one a dispatch under that scope object
joins. Pulls nothing: an image that is not on
this machine ends the script with exit 3. Everything it starts carries the label
``cyberorch.shadow_lab=s8``, which ``stop_lab.sh`` removes by. ``start_lab.sh`` (S8's HTTP target)
is not changed.
"""

from __future__ import annotations

import ast
import base64
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
TABLE = REPO / "tests" / "test_provenance_real_nmap_run3.py"
SUBNET = "10.82.0.0/24"
TARGET_IP = "10.82.0.10"
PORT = 2222
NAME = "shadow-lab-target"
LABEL = "cyberorch.shadow_lab=s8"
TARGET_IMAGE = "python:3.12-slim"
SCANNER_IMAGE = "cyberorch/nmap:local"


def table_constants() -> dict:
    """The table's target program and banner, read with ``ast`` (the table is not run), and checked
    to be for this laboratory."""
    wanted = {"LAB_TARGET", "LAB_PORT", "BANNER", "SERVER_PROGRAM"}
    found = {}
    for node in ast.parse(TABLE.read_text()).body:
        if isinstance(node, ast.Assign) and len(node.targets) == 1:
            name = getattr(node.targets[0], "id", None)
            if name in wanted:
                found[name] = ast.literal_eval(node.value)
    missing = wanted - set(found)
    if missing:
        raise RuntimeError(f"the table lacks {sorted(missing)}")
    if (found["LAB_TARGET"], found["LAB_PORT"]) != (TARGET_IP, PORT):
        raise RuntimeError("the table's laboratory is not this script's")
    if f'("0.0.0.0", {PORT})' not in found["SERVER_PROGRAM"]:
        raise RuntimeError(f"the table's program does not listen on {PORT}")
    return found


def commands(network: str, constants: dict) -> list[list[str]]:
    """The docker commands that start the target, in order."""
    banner = base64.b64encode(constants["BANNER"]).decode()
    program = constants["SERVER_PROGRAM"]
    return [["docker", "rm", "-f", NAME],
            ["docker", "run", "-d", "--pull", "never", "--name", NAME, "--network", network,
             "--ip", TARGET_IP, "--label", LABEL, TARGET_IMAGE, "python", "-c", program, banner]]


def main(*, run=subprocess.run, sandbox=None) -> int:
    constants = table_constants()
    for image in (SCANNER_IMAGE, TARGET_IMAGE):
        if run(["docker", "image", "inspect", image], capture_output=True).returncode != 0:
            print(f"start_lab_banner: the image {image} is not on this machine; nothing is pulled",
                  file=sys.stderr)
            return 3
    if sandbox is None:
        from tool_gateway.sandbox import DockerSandbox
        sandbox = DockerSandbox()
    sandbox.ensure_network([SUBNET])
    network = sandbox.network_name([SUBNET])
    first, start = commands(network, constants)
    run(first, capture_output=True)                  # a target left by an earlier start, if any
    done = run(start, capture_output=True)
    if done.returncode != 0:
        print("start_lab_banner: the target did not start", file=sys.stderr)
        return 1
    print(f"network: {network}")
    print(f"target: {NAME} at {TARGET_IP}:{PORT}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
