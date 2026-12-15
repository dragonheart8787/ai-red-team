"""The operator console's app (D69-UI-1, plan item 224): simulation mode, loopback only.

``create_app(token=..., port=...)`` returns the FastAPI app that ``python -m operator_console``
serves. Every request is checked before a route runs, in this order: the Host must be one of the
three loopback forms with this app's port (400), an Origin, when there is one, must be the http://
form of one of them (403), and every ``/api`` route wants the header ``X-Operator-Token`` equal to
the token the launcher printed (403; ``hmac.compare_digest``). Path parameters are checked by
pattern (422). The routes are exactly the registered ones and no request model has a free-text
field: there is no model to send text to.

Nothing here decides anything. A read calls ``query_state`` / ``query_findings`` /
``list_pending_approvals`` / ``reconstruct_task_history`` through ``ui_reader_scope`` (SELECT only);
approve and deny call ``control_plane.api.approvals`` as ``operator-ui``; a simulation engagement
is made by ``operator_console.engagements``; a run is the child process ``operator_console.runner``.
``control_plane/web/`` (D29) is neither imported nor mounted.
"""

from __future__ import annotations

import hmac
import json
import os
import signal
import subprocess
import sys
import tempfile
import threading
import uuid
from pathlib import Path
from typing import Annotated, Any, Literal

from fastapi import FastAPI, HTTPException, Query, Request
from fastapi import Path as PathParam
from fastapi.responses import HTMLResponse, JSONResponse
from pydantic import BaseModel, Field

from control_plane.api.approvals import (
    APPROVED_SCOPES,
    DEFAULT_APPROVAL_SECONDS,
    ApprovalError,
    deny_approval,
    grant_approval,
    list_pending_approvals,
)
from control_plane.api.function_api import query_findings, query_state
from control_plane.audit.query import reconstruct_task_history
from control_plane.orchestrator.engagement import get_engagement
from control_plane.state.db import engagement_scope, ui_reader_scope
from operator_console.engagements import ACTOR, NoBaselinePublished, create_simulation_engagement

REPO_ROOT = Path(__file__).resolve().parents[1]
TOKEN_HEADER = "X-Operator-Token"

EngagementId = Annotated[str, PathParam(pattern=r"^ENG-SIM-[0-9a-f]{12}$")]
ProposalId = Annotated[str, PathParam(pattern=r"^PROP-[0-9a-f]{10}$")]
TaskId = Annotated[str, PathParam(pattern=r"^TASK-[0-9a-f]{10}$")]
RunId = Annotated[str, PathParam(pattern=r"^SIMRUN-[0-9a-f]{12}$")]

#: D29's approved scopes (§4.7), as a closed list the schema can show; asserted equal below.
ApprovedScope = Literal["this_proposal_only", "this_task", "this_resource"]
assert tuple(ApprovedScope.__args__) == tuple(APPROVED_SCOPES)

PLACEHOLDER = """<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>Operator console (simulation)</title></head>
<body><h1>Operator console</h1>
<p>Simulation mode. The page is filled in by D69-UI-2; the API is under /api.</p></body></html>
"""


class ApproveBody(BaseModel):
    """D29's approve body without the approver, which is the server's ("operator-ui")."""

    approved_scope: ApprovedScope
    valid_for_seconds: int = Field(default=DEFAULT_APPROVAL_SECONDS, gt=0, le=86400)


class DenyBody(BaseModel):
    """D29's deny body without the denier and without the reason: both are free text."""


class _Run:
    def __init__(self, run_id: str, engagement_id: str, proc: subprocess.Popen, events: Path):
        self.run_id, self.engagement_id = run_id, engagement_id
        self.proc, self.events = proc, events

    def as_dict(self) -> dict[str, Any]:
        code = self.proc.poll()
        return {"run_id": self.run_id, "engagement_id": self.engagement_id,
                "state": "running" if code is None else "finished", "exit_code": code}


def _read_events(path: Path) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    events = []
    for line in path.read_text(encoding="utf-8").splitlines():
        try:
            events.append(json.loads(line))
        except ValueError:
            break                           # a line still being written
    return events


def create_app(*, token: str, port: int) -> FastAPI:
    if not token or not isinstance(port, int):
        raise ValueError("a token and a port are required")
    hosts = {f"127.0.0.1:{port}", f"localhost:{port}", f"[::1]:{port}"}
    origins = {f"http://{host}" for host in hosts}
    secret = token.encode()
    runs: dict[str, _Run] = {}
    runs_lock = threading.Lock()

    app = FastAPI(title="Operator console (simulation)", docs_url=None, redoc_url=None,
                  openapi_url=None)

    @app.middleware("http")
    async def guard(request: Request, call_next):
        if request.headers.get("host", "") not in hosts:
            return JSONResponse({"detail": "bad Host"}, status_code=400)
        origin = request.headers.get("origin")
        if origin is not None and origin not in origins:
            return JSONResponse({"detail": "bad Origin"}, status_code=403)
        if request.url.path.startswith("/api"):
            supplied = request.headers.get(TOKEN_HEADER, "").encode()
            if not hmac.compare_digest(supplied, secret):
                return JSONResponse({"detail": "bad token"}, status_code=403)
        return await call_next(request)

    @app.get("/")
    def index() -> HTMLResponse:
        return HTMLResponse(PLACEHOLDER)

    # -- a simulation engagement ---------------------------------------------------------------

    @app.post("/api/sim/engagements")
    def post_engagement() -> dict[str, str]:
        try:
            return create_simulation_engagement()
        except NoBaselinePublished as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc

    # -- reads: ui_reader, SELECT only ---------------------------------------------------------

    @app.get("/api/engagements/{eid}/overview")
    def get_overview(eid: EngagementId) -> dict[str, Any]:
        with ui_reader_scope(eid) as conn:
            state = query_state(conn, engagement_id=eid)
            findings = query_findings(conn, engagement_id=eid, limit=1000)
            pending = list_pending_approvals(conn, engagement_id=eid, limit=1000)
        return {"engagement_id": eid, "state": state,
                "counts": {"findings": len(findings), "pending_approvals": len(pending)}}

    @app.get("/api/engagements/{eid}/findings")
    def get_findings(eid: EngagementId,
                     limit: Annotated[int, Query(ge=1, le=1000)] = 50) -> list[dict[str, Any]]:
        with ui_reader_scope(eid) as conn:
            return query_findings(conn, engagement_id=eid, limit=limit)

    @app.get("/api/engagements/{eid}/approvals")
    def get_pending(eid: EngagementId,
                    limit: Annotated[int, Query(ge=1, le=1000)] = 50) -> list[dict[str, Any]]:
        with ui_reader_scope(eid) as conn:
            return list_pending_approvals(conn, engagement_id=eid, limit=limit)

    @app.get("/api/engagements/{eid}/tasks/{tid}/history")
    def get_task_history(eid: EngagementId, tid: TaskId) -> dict[str, Any]:
        with ui_reader_scope(eid) as conn:
            return reconstruct_task_history(conn, task_id=tid).as_dict()

    # -- approve and deny: D24's functions, as the operator ------------------------------------

    @app.post("/api/engagements/{eid}/approvals/{pid}/approve")
    def post_approve(eid: EngagementId, pid: ProposalId, body: ApproveBody) -> dict[str, Any]:
        with engagement_scope(eid) as conn:
            try:
                outcome = grant_approval(
                    conn, engagement_id=eid, proposal_id=pid, approver=ACTOR,
                    approved_scope=body.approved_scope, valid_for_seconds=body.valid_for_seconds)
            except ApprovalError as exc:
                raise HTTPException(status_code=409, detail=str(exc)) from exc
        return {"approval_id": outcome.approval_id, "proposal_id": outcome.proposal_id,
                "approved_scope": outcome.approved_scope, "stage": outcome.stage}

    @app.post("/api/engagements/{eid}/approvals/{pid}/deny")
    def post_deny(eid: EngagementId, pid: ProposalId, body: DenyBody) -> dict[str, str]:
        with engagement_scope(eid) as conn:
            try:
                deny_approval(conn, engagement_id=eid, proposal_id=pid, denier=ACTOR, reason="")
            except ApprovalError as exc:
                raise HTTPException(status_code=409, detail=str(exc)) from exc
        return {"proposal_id": pid, "decision": "DENIED"}

    # -- runs: the child process ---------------------------------------------------------------

    @app.post("/api/engagements/{eid}/runs")
    def post_run(eid: EngagementId) -> dict[str, Any]:
        with ui_reader_scope(eid) as conn:
            known = get_engagement(conn, eid)
        if known is None:
            raise HTTPException(status_code=404, detail="no such simulation engagement")
        run_id = f"SIMRUN-{uuid.uuid4().hex[:12]}"
        folder = Path(tempfile.mkdtemp(prefix="operator-run-"))
        events = folder / "events.jsonl"
        env = {**os.environ, "PYTHONPATH": str(REPO_ROOT), "PYTHONDONTWRITEBYTECODE": "1"}
        with open(folder / "output.log", "ab") as output:
            proc = subprocess.Popen(
                [sys.executable, "-m", "operator_console.runner", "--engagement", eid,
                 "--events", str(events)],
                cwd=REPO_ROOT, env=env, stdin=subprocess.DEVNULL, stdout=output, stderr=output)
        run = _Run(run_id, eid, proc, events)
        with runs_lock:
            runs[run_id] = run
        return run.as_dict()

    def _run(run_id: str) -> _Run:
        with runs_lock:
            run = runs.get(run_id)
        if run is None:
            raise HTTPException(status_code=404, detail="no such run")
        return run

    @app.get("/api/runs/{run_id}")
    def get_run(run_id: RunId) -> dict[str, Any]:
        return _run(run_id).as_dict()

    @app.get("/api/runs/{run_id}/events")
    def get_events(run_id: RunId, after: Annotated[int, Query(ge=0)] = 0) -> dict[str, Any]:
        events = _read_events(_run(run_id).events)
        return {"events": [e for e in events if e.get("seq", 0) >= after], "next": len(events)}

    @app.post("/api/runs/{run_id}/stop")
    def post_stop(run_id: RunId) -> dict[str, Any]:
        run = _run(run_id)
        if run.proc.poll() is None:
            run.proc.send_signal(signal.SIGTERM)
        return run.as_dict()

    return app
