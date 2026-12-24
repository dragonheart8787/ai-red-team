"""The runner: one simulated run of one simulation engagement, as a child process (plan item 224).

    python -m operator_console.runner --engagement ENG-SIM-<12 hex> --events PATH

It enrols the engagement for the harness (``scripts.manage_harness_enrolment.register``, purpose
``harness_lab``, actor ``operator-ui``), runs ``scripts/run_harness.py``'s ``main`` in its main
thread with the approved factory ``operator_console.simulation:build`` and the bounds below, and
withdraws the engagement in a ``finally`` block -- after an exception, after a SIGTERM and after any
exit code. ``run_harness`` installs its own handlers for SIGINT and SIGTERM once it runs (a stop at
its next safe point); before that, a SIGTERM raises ``SystemExit`` here, so the engagement is
withdrawn in that case too. A SIGKILL cannot be answered by any code: it leaves the engagement
enrolled (plan item 224, item (4)).

The bounds are constants of this module; there is no argument for them, and an unknown argument is
the argument parser's usage error (exit 2). One JSON object per line goes to ``--events``:

``enrolled``, ``banner``, ``refusal``, ``call``, ``round``, ``stop``, ``withdrawn`` and ``error``,
each with a running ``seq``. No event carries text a role wrote: a call keeps its role, model,
latency, tokens and whether it failed; a refusal keeps the harness's closed vocabulary.

The exit code is ``run_harness``'s (2: another instance holds the lock, reported and not retried);
20: the enrolment was refused (nothing was enrolled, nothing is withdrawn); 21: the withdrawal
failed; 1: anything else.
"""

from __future__ import annotations

import argparse
import json
import os
import signal
import sys
import time
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from control_plane.config import load_dotenv  # noqa: E402
from control_plane.state.db import get_engine  # noqa: E402
from operator_console import simulation  # noqa: E402
from operator_console.engagements import ACTOR, ENGAGEMENT_ID  # noqa: E402
from operator_console.simulation import FACTORY, SCENARIOS  # noqa: E402
from scripts import manage_harness_enrolment, run_harness  # noqa: E402

#: What a run is bounded by. Not arguments: the interface cannot change them. ``max_model_calls``
#: counts role calls (no model exists); a scripted run makes about 6 and ends by no progress.
BOUNDS = {"window_limit": 25, "max_rounds": 8, "max_model_calls": 8, "no_progress_limit": 3,
          "live_task_limit": 10, "max_minutes": 10}
OBJECTIVE = "Simulation: scan 10.82.0.10 port 8080 with scripted roles (no model, no network)."
PURPOSE = "harness_lab"
EXIT_UNEXPECTED = 1
EXIT_ENROL_REFUSED = 20
EXIT_WITHDRAW_FAILED = 21


class EventLog:
    """One JSON object per line, each flushed as it is written, with a running ``seq``."""

    def __init__(self, path: Path) -> None:
        self._file = open(path, "a", buffering=1, encoding="utf-8")
        self._seq = 0

    def emit(self, kind: str, **data) -> None:
        line = json.dumps({"seq": self._seq, "type": kind, "at": time.time(), **data},
                          default=str, sort_keys=True)
        self._seq += 1
        self._file.write(line + "\n")
        self._file.flush()
        os.fsync(self._file.fileno())

    def close(self) -> None:
        self._file.close()


class EventObserver:
    """What ``run_harness.main(observer=...)`` is told, written as events."""

    def __init__(self, log: EventLog) -> None:
        self._log = log

    def on_banner(self, facts) -> None:
        self._log.emit("banner", facts=facts)

    def on_refusal(self, side, reason, *_more) -> None:
        self._log.emit("refusal", side=side, reason=reason)

    def on_call(self, role, call) -> None:
        self._log.emit("call", role=role, model=getattr(call, "model", ""),
                       failed=bool(getattr(call, "failed", False)),
                       latency_seconds=getattr(call, "latency_seconds", 0.0),
                       input_tokens=getattr(call, "input_tokens", 0),
                       output_tokens=getattr(call, "output_tokens", 0))

    def on_round(self, number, progress) -> None:
        self._log.emit("round", number=number, progress=bool(progress))

    def on_stop(self, reason, code, cap, token_use) -> None:
        self._log.emit("stop", reason=reason, code=code, cap=cap, token_use=token_use)

    # D69-OBS (plan item 233): told to every observer; the console writes no event for them,
    # because its event types are fixed (UI-1's EVENT_TYPES, plan item 224).

    def on_plan(self, round_, engagement_id, result) -> None:
        return None

    def on_work(self, round_, engagement_id, task_id, result) -> None:
        return None

    def on_proposal(self, round_, engagement_id, task_id, proposal, outcome) -> None:
        return None

    def on_task_end(self, round_, engagement_id, task_id, summary) -> None:
        return None

    def on_counters(self, rounds, counters) -> None:
        return None


def _harness_argv() -> list[str]:
    argv = ["run", "--role-factory", FACTORY, "--objective", OBJECTIVE]
    for name, value in BOUNDS.items():
        argv += [f"--{name.replace('_', '-')}", str(value)]
    return argv


def _terminate(signum, _frame) -> None:
    raise SystemExit(128 + signum)


def _enrol(engagement_id: str) -> str | None:
    with get_engine().begin() as conn:
        return manage_harness_enrolment.register(conn, engagement_id, PURPOSE, ACTOR)


def _withdraw(engagement_id: str) -> str | None:
    with get_engine().begin() as conn:
        return manage_harness_enrolment.withdraw(conn, engagement_id, ACTOR)


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="python -m operator_console.runner")
    parser.add_argument("--engagement", required=True)
    parser.add_argument("--events", required=True)
    parser.add_argument("--scenario", choices=SCENARIOS, default="basic")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = _parser()
    args = parser.parse_args(argv)
    if not ENGAGEMENT_ID.fullmatch(args.engagement):
        parser.error("--engagement is a simulation engagement, ENG-SIM- and 12 hex digits")
    load_dotenv()
    log = EventLog(Path(args.events))
    signal.signal(signal.SIGTERM, _terminate)
    simulation.use_scenario(args.scenario)
    code = EXIT_UNEXPECTED
    enrolled = False
    try:
        refusal = _enrol(args.engagement)
        if refusal is not None:
            log.emit("error", where="enrol", reason=refusal)
            return EXIT_ENROL_REFUSED
        enrolled = True
        log.emit("enrolled", engagement_id=args.engagement, purpose=PURPOSE, actor=ACTOR)
        code = run_harness.main(_harness_argv(), observer=EventObserver(log))
    except (SystemExit, KeyboardInterrupt) as exc:
        code = exc.code if isinstance(exc, SystemExit) and isinstance(exc.code, int) \
            else EXIT_UNEXPECTED
        log.emit("error", where="signal", code=code)
    except Exception as exc:  # noqa: BLE001 - only its type is written
        log.emit("error", where="run", kind=type(exc).__name__)
    finally:
        if enrolled:
            try:
                result = _withdraw(args.engagement)
            except Exception as exc:  # noqa: BLE001
                log.emit("error", where="withdraw", kind=type(exc).__name__)
                code = EXIT_WITHDRAW_FAILED if code == 0 else code
            else:
                log.emit("withdrawn", engagement_id=args.engagement, result=result or "ok")
        log.close()
    return code


if __name__ == "__main__":
    raise SystemExit(main())
