"""An engagement for the tests of the findings report (D69-REPORT, plan item 319).

A :class:`World` holds the rows the report reads as plain values and gives them to the gate as they
are (:meth:`World.rows`) or writes them into the database (:meth:`World.store`). All of it is made
up for the test: ``ENG-TEST-`` names, documentation addresses, no run, no model, no network.
"""

from __future__ import annotations

import copy
import hashlib
import json
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from sqlalchemy import text

from control_plane.audit.logger import record_audit
from tests.helpers import committing_scope

HOST, NAME, REPO = "192.0.2.10", "app.example.test", "file:///srv/repo#main"
START = datetime(2027, 1, 2, 1, 0, 0, tzinfo=UTC)
TOOLS = {"network.scan": "nmap", "network.recon": "nmap", "web.get": "curl", "dns.resolve": "dnsx",
         "http.fingerprint": "whatweb", "code.secrets": "gitleaks", "code.scan": "semgrep"}
WEB = {
    "untrusted_content": True, "method": "GET", "status_code": 200, "content_type": "text/html",
    "headers": {"content-type": "text/html", "server": "ExampleServer/1.0"}, "dropped_headers": 0,
}
VIEWS: dict[str, dict[str, Any]] = {
    "network.scan": {
        "untrusted_content": True, "hosts": [HOST], "port_count": 1,
        "open_ports": [{"port": 8080, "protocol": "tcp", "state": "open",
                        "service": "http-proxy"}]},
    "network.recon": {"untrusted_content": True, "hosts": [HOST], "open_ports": []},
    "web.get": WEB,
    "http.fingerprint": {
        "untrusted_content": True, "parsed": True, "http_status": 200, "plugin_count": 2,
        "plugins": [{"name": "HTTPServer"},
                    {"name": "ExampleWare", "version": ["2.4"], "certainty": 100}]},
    "dns.resolve": {
        "untrusted_content": True, "dropped_values": 0, "unparsable_lines": 0,
        "records": [{"host": NAME, "a": [HOST], "aaaa": ["2001:db8::10"]}]},
    "code.secrets": {
        "untrusted_content": True, "scan_complete": True, "history_complete": True,
        "finding_count": 1, "omitted_findings": 0,
        "notable_findings": [{"rule_id": "example-rule", "path": "config.env", "start_line": 3,
                              "commit": "0" * 40, "entropy": 3.5}]},
    "code.scan": {
        "untrusted_content": True, "finding_count": 1,
        "notable_findings": [{"check_id": "example.check", "path": "app.py", "start_line": 1,
                              "end_line": 2, "severity": "WARNING", "message": "m",
                              "snippet": "s"}]},
}


def _defaults(action: str) -> tuple[dict[str, Any], dict[str, Any]]:
    """The proposal's target and the parameters that were carried out."""
    if action in ("network.scan", "network.recon"):
        return ({"logical_identity": {"type": "ip", "value": HOST}, "port": None, "path": None},
                {"target": HOST, "ports": "8080", "scan_type": "connect"})
    if action in ("web.get", "http.fingerprint"):
        return ({"logical_identity": {"type": "ip", "value": HOST}, "port": 8080, "path": "/"},
                {"url": f"http://{HOST}:8080/"})
    if action == "dns.resolve":
        return ({"logical_identity": {"type": "fqdn", "value": NAME}},
                {"target": NAME, "dns_server": "192.0.2.53"})
    return {"logical_identity": {"type": "repo", "value": REPO}}, {"target": REPO}


class World:
    def __init__(self, directory: Path, engagement_id: str | None = None) -> None:
        self.eid = engagement_id or f"ENG-TEST-{uuid.uuid4().hex[:12]}"
        self.directory, self.mark, self.count = directory, uuid.uuid4().hex[:6], 0
        self.tables: dict[str, list[dict[str, Any]]] = {name: [] for name in (
            "evidence", "runs", "proposals", "capabilities", "approvals", "scope_objects", "assets",
            "produced", "recorded")}
        self.scope, self.asset = f"SCOPE-{self.mark}", f"ASSET-{self.mark}"
        self.tables["scope_objects"].append(
            {"scope_object_id": self.scope, "engagement_id": self.eid})
        self.tables["assets"].append({
            "asset_id": self.asset, "engagement_id": self.eid,
            "classification_source": "operator_declared",
            "classification_authority": "AUTHORITATIVE"})

    def __getattr__(self, name: str) -> list[dict[str, Any]]:
        try:
            return self.__dict__["tables"][name]
        except KeyError:
            raise AttributeError(name) from None

    def _id(self, prefix: str, number: int) -> str:
        return f"{prefix}-{self.mark}{number:06d}"

    def propose(self, action: str, *, decision: str | None = "ALLOW", stage: str = "recorded",
                target: dict | None = None, reason: Any = "because", asset: bool = True,
                reasons: tuple[str, ...] = ()) -> dict[str, Any]:
        self.count += 1
        row = {
            "proposal_id": self._id("PROP", self.count), "engagement_id": self.eid,
            "action": action, "target": copy.deepcopy(target or _defaults(action)[0]),
            "reason": reason, "decision": decision, "decision_reasons": list(reasons),
            "pipeline_stage": stage, "authorized_scope_object_id": self.scope,
            "classified_asset_id": self.asset if asset else None, "provenance_complete": True,
            "created_at": (START + timedelta(minutes=self.count)).isoformat()}
        self.proposals.append(row)
        return row

    def add(self, action: str, *, view: dict | None = None, params: dict | None = None,
            status: str = "succeeded", source: str | None = None, at: datetime | None = None,
            **proposal) -> str:
        """One action that was carried out, with its evidence, whose id is given back."""
        made = self.propose(action, **proposal)
        number, pid = self.count, made["proposal_id"]
        run, cap, evidence = (self._id(p, number) for p in ("RUN", "CAP", "EV"))
        approval = None
        if made["decision"] == "HUMAN_APPROVAL":
            approval = self._id("APR", number)
            self.approvals.append(
                {"approval_id": approval, "engagement_id": self.eid, "proposal_id": pid})
        self.capabilities.append({"capability_id": cap, "engagement_id": self.eid,
                                  "proposal_id": pid, "approval_id": approval})
        context = {}
        if source is not None:
            context = {"source_evidence_id": source,
                       "source_raw_sha256": self.one("evidence", source)["raw_sha256"]}
        raw = self.directory / f"{evidence}.bin"
        raw.write_bytes(f"raw {evidence}".encode())
        sha = hashlib.sha256(raw.read_bytes()).hexdigest()
        when = (at or START + timedelta(minutes=number)).isoformat()
        self.runs.append({
            "run_id": run, "engagement_id": self.eid, "proposal_id": pid, "capability_id": cap,
            "status": status, "execution_context": context,
            "normalized_params": copy.deepcopy(
                _defaults(action)[1] if params is None else params)})
        self.evidence.append({
            "evidence_id": evidence, "engagement_id": self.eid, "run_id": run,
            "raw_artifact_path": str(raw), "raw_sha256": sha, "raw_collected_at": when,
            "derived_view": copy.deepcopy(VIEWS[action] if view is None else view),
            "tool": TOOLS[action], "tool_version": "1.0", "ruleset_version": None})
        self.produced.append({"engagement_id": self.eid, "from_id": run, "to_id": evidence})
        self.recorded.append(
            {"engagement_id": self.eid, "subject_id": evidence, "raw_sha256": sha})
        return evidence

    def one(self, table: str, ident: str) -> dict[str, Any]:
        """The row of ``table`` that belongs to the evidence, proposal or run ``ident``."""
        if table == "evidence":
            return next(row for row in self.evidence if row["evidence_id"] == ident)
        run = next(row for row in self.runs
                   if row["run_id"] == self.one("evidence", ident)["run_id"])
        if table == "runs":
            return run
        key = {"proposals": "proposal_id", "approvals": "proposal_id",
               "capabilities": "capability_id"}[table]
        return next(row for row in self.tables[table] if row[key] == run[key])

    def every_action(self) -> dict[str, str]:
        """One of each, all of it good."""
        made = {action: self.add(action) for action in
                ("network.scan", "web.get", "dns.resolve", "code.secrets", "code.scan")}
        made["http.fingerprint"] = self.add("http.fingerprint", source=made["web.get"])
        return made

    def rows(self):
        from control_plane.reporting.gate import Rows
        return Rows(self.eid, **copy.deepcopy(self.tables))

    def store(self, registry) -> None:
        """The same rows in the database, of an engagement that is there (``registry``'s)."""
        registry.scope(scope_object_id=self.scope, type="cidr", value="192.0.2.0/24",
                       allowed_actions=["network.scan"])
        registry.metadata(asset_id=self.asset, identity_type="ip", identity_value=HOST,
                          resource_class=["network_host"], data_class=["lab_data"],
                          source="operator_declared", authority="AUTHORITATIVE")
        with committing_scope(self.eid) as conn:
            for row in self.proposals:
                conn.execute(text("""
                    INSERT INTO action_proposals (proposal_id, engagement_id, agent_id,
                        request_idempotency_key, action, target, "authorization", discovery, reason,
                        decision, decision_reasons, pipeline_stage, authorized_scope_object_id,
                        classified_asset_id, provenance_complete, created_at)
                    VALUES (:proposal_id, :engagement_id, 'worker-1', :proposal_id, :action,
                        CAST(:target AS jsonb), '{}', '{}', :reason, :decision, :decision_reasons,
                        :pipeline_stage, :authorized_scope_object_id, :classified_asset_id,
                        :provenance_complete, CAST(:created_at AS timestamptz))"""),
                    {**row, "target": json.dumps(row["target"])})
            for row in self.approvals:
                conn.execute(text("""
                    INSERT INTO approvals (approval_id, engagement_id, proposal_id, action_class,
                        valid_until, approved_by, approved_scope)
                    VALUES (:approval_id, :engagement_id, :proposal_id, 'active',
                        now() + interval '1 hour', 'tester', 'this_proposal_only')"""), row)
            for row in self.capabilities:
                conn.execute(text("""
                    INSERT INTO capabilities (capability_id, engagement_id, agent_id, proposal_id,
                        action, policy_version, lease_expires_at, approval_id)
                    VALUES (:capability_id, :engagement_id, 'worker-1', :proposal_id, 'x', 1, now(),
                        :approval_id)"""), row)
            for row in self.runs:
                conn.execute(text("""
                    INSERT INTO tool_runs (run_id, engagement_id, proposal_id, capability_id, tool,
                        tool_version, normalized_target, normalized_params, execution_context,
                        execution_fingerprint, status)
                    VALUES (:run_id, :engagement_id, :proposal_id, :capability_id, 'x', '1', 't',
                        CAST(:params AS jsonb), CAST(:context AS jsonb), :run_id, :status)"""),
                    {**row, "params": json.dumps(row["normalized_params"]),
                     "context": json.dumps(row["execution_context"])})
            for row in self.evidence:
                conn.execute(text("""
                    INSERT INTO evidence (evidence_id, engagement_id, run_id, type,
                        raw_artifact_path, raw_sha256, raw_collected_at, derived_view, tool,
                        tool_version)
                    VALUES (:evidence_id, :engagement_id, :run_id, 'tool_output',
                        :raw_artifact_path, :raw_sha256, CAST(:raw_collected_at AS timestamptz),
                        CAST(:view AS jsonb), :tool, :tool_version)"""),
                    {**row, "view": json.dumps(row["derived_view"])})
            for row in self.produced:
                conn.execute(text("""
                    INSERT INTO provenance_edges (engagement_id, from_type, from_id, to_type, to_id,
                        relation)
                    VALUES (:engagement_id, 'tool_run', :from_id, 'evidence', :to_id,
                        'produced')"""), row)
        for row in self.recorded:
            record_audit(engagement_id=self.eid, actor="tool_gateway",
                         event_type="evidence.recorded", subject_type="evidence",
                         subject_id=row["subject_id"], payload={"raw_sha256": row["raw_sha256"]})
