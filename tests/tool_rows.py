"""One row per registered action: what the conformance suite needs to know about its tool (K2a).

``tests/test_tool_conformance.py`` checks that the keys are exactly ``registry.ADAPTERS``, that each
row is complete, and then uses the rows for the deadline cells (b) and the garbage-input cells
(e). A new tool adds its row here; this file is in the tool scope of
``scripts/check_tool_scope.py``, the suite that reads it is not.

Fields:

* ``module`` -- the adapter module's import path; must be the module the registry maps the action
  to.
* ``deadline`` -- how the tool is told to stop before the sandbox kills it:
  ``Flag(flag, value)``, the command carries ``flag`` followed by ``value`` formatted with
  ``n = tool_deadline(budget)`` (the browser's value is ``min(nav_timeout, n)``, which for the
  cell's budget is ``n``); or ``HelperOnly(reason)``, the tool has no verified whole-run flag and
  the bound is the sandbox's deadline helper (D65-A) around ``plan.max_duration_seconds``.
* ``plan_constraints`` / ``plan_target`` -- a valid ``build_plan`` call for the deadline cell.
* ``json_output`` -- the tool's stdout is one JSON document (a truncated one cannot be parsed; K2b1
  makes such a run FAILED).
* ``derive_kwargs`` -- the keywords ``derive_view`` needs besides stdout and stderr.
* ``parser`` -- the name of the full parser ``dispatch.py`` calls outside ``derive_view``
  (``parse_graph``) or ``derive_view`` calls (``parse_findings``), whose contract is to return or
  to raise ``ValueError``/``KeyError`` only; None when there is none.
* ``trusted_bools`` / ``trusted_ints`` / ``trusted_constants`` -- the view's keys the system
  computes rather than copies from the target: each must keep its type (``bool``; ``int`` and not
  ``bool``) or its constant value whatever the tool printed.

* ``stdout_cap`` / ``stderr_cap`` -- the bytes of each stream the sandbox keeps (K2b1): the
  adapter's ``STDOUT_CAP_BYTES`` and ``STDERR_CAP_BYTES`` must equal them
  (``tests/test_sandbox_output_cap.py``). The values are not measured; changing one is an explicit
  commit.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

KIB = 1024
MIB = 1024 * KIB
#: Every tool's stderr cap (K2b1).
STDERR_CAP = 256 * KIB


@dataclass(frozen=True)
class Flag:
    flag: str
    value: str  # formatted with n = tool_deadline(budget)


@dataclass(frozen=True)
class HelperOnly:
    reason: str


@dataclass(frozen=True)
class ToolRow:
    module: str
    deadline: Flag | HelperOnly
    plan_constraints: dict[str, Any]
    plan_target: str
    json_output: bool
    stdout_cap: int
    stderr_cap: int
    derive_kwargs: dict[str, Any] = field(default_factory=dict)
    parser: str | None = None
    trusted_bools: tuple[str, ...] = ()
    trusted_ints: tuple[str, ...] = ()
    trusted_constants: dict[str, Any] = field(default_factory=dict)


_NMAP = dict(
    module="tool_gateway.adapters.nmap",
    deadline=Flag("--host-timeout", "{n}s"),
    plan_constraints={}, plan_target="10.78.0.10", json_output=False,
    stdout_cap=2 * MIB, stderr_cap=STDERR_CAP,
    trusted_bools=("untrusted_content", "nmap_reported_no_route", "stdout_truncated"),
    trusted_ints=("port_count",),
)

_HTTP_TRUSTED = dict(
    trusted_bools=("untrusted_content", "redirect_not_followed", "body_truncated"),
    trusted_ints=("body_bytes",),
)

TOOL_ROWS: dict[str, ToolRow] = {
    "network.scan": ToolRow(**_NMAP),
    "network.recon": ToolRow(**_NMAP),
    "web.get": ToolRow(
        module="tool_gateway.adapters.http_get",
        deadline=Flag("--max-time", "{n}"),
        plan_constraints={}, plan_target="10.78.0.10", json_output=False,
        stdout_cap=512 * KIB, stderr_cap=STDERR_CAP,
        trusted_constants={"method": "GET"}, **_HTTP_TRUSTED,
    ),
    "web.post": ToolRow(
        module="tool_gateway.adapters.http_post",
        deadline=Flag("--max-time", "{n}"),
        plan_constraints={"port": 8080, "path": "/submit", "body": "q=1"},
        plan_target="10.78.0.10", json_output=False,
        stdout_cap=512 * KIB, stderr_cap=STDERR_CAP,
        trusted_constants={"method": "POST"},
        trusted_bools=("untrusted_content", "redirect_not_followed", "body_truncated",
                       "request_body_was_supplied_by_capability"),
        trusted_ints=("body_bytes",),
    ),
    "web.render": ToolRow(
        module="tool_gateway.adapters.browser",
        deadline=Flag("--nav-timeout-seconds", "{n}"),
        plan_constraints={}, plan_target="app.example.com", json_output=True,
        stdout_cap=1 * MIB, stderr_cap=STDERR_CAP,
        trusted_bools=("untrusted_content", "refused"),
        trusted_constants={"action": "web.render"},
    ),
    "ad.collect": ToolRow(
        module="tool_gateway.adapters.ad_collector",
        deadline=HelperOnly(
            "no bloodhound-python whole-run flag has been verified, and the adapter refuses to "
            "invent one (tool_gateway/adapters/ad_collector.py build_plan, on max_queries_issued "
            "and max_duration_seconds); its tool_deadline is defined but not used"),
        plan_constraints={"domain_username": "svc-account"}, plan_target="corp.example.com",
        json_output=True, stdout_cap=16 * MIB, stderr_cap=STDERR_CAP, parser="parse_graph",
        trusted_bools=("untrusted_content",),
        trusted_ints=("computers_seen", "users_seen", "groups_seen", "edge_count"),
    ),
    "code.scan": ToolRow(
        module="tool_gateway.adapters.semgrep",
        deadline=HelperOnly(
            "semgrep's --timeout is per file and rule, not a whole-run limit, and no whole-run "
            "flag of semgrep 1.178.0 has been verified (K2 stage 0, O5)"),
        plan_constraints={}, plan_target="x#main", json_output=True,
        stdout_cap=8 * MIB, stderr_cap=STDERR_CAP,
        derive_kwargs={"repo_local_path": "/nonexistent-k2a-path"}, parser="parse_findings",
        trusted_bools=("untrusted_content", "first_party_source_content"),
        trusted_ints=("finding_count",),
    ),
    "code.secrets": ToolRow(
        module="tool_gateway.adapters.gitleaks",
        deadline=Flag("--timeout", "{n}"),
        plan_constraints={}, plan_target="x#main", json_output=True,
        stdout_cap=4 * MIB, stderr_cap=STDERR_CAP,
        derive_kwargs={"repo_local_path": "/nonexistent-k2a-path"},
        trusted_bools=("untrusted_content", "first_party_source_content", "scan_complete"),
        trusted_ints=("finding_count", "omitted_findings"),
    ),
    "dns.resolve": ToolRow(
        module="tool_gateway.adapters.dnsx",
        deadline=HelperOnly(
            "dnsx's -timeout is per query, and dnsx 1.3.1 has no whole-run flag "
            "(internal/runner/options.go read at recon stage 0b)"),
        plan_constraints={"dns_server": "10.96.75.53"}, plan_target="www.lab.cyberorch.test",
        json_output=True, stdout_cap=256 * KIB, stderr_cap=STDERR_CAP,
        trusted_bools=("untrusted_content",),
        trusted_ints=("record_count", "unparsable_lines"),
        trusted_constants={"action": "dns.resolve"},
    ),
    "http.fingerprint": ToolRow(
        module="tool_gateway.adapters.whatweb",
        deadline=HelperOnly(
            "whatweb's --read-timeout and --open-timeout are per request, and in file mode it "
            "makes none; it has no whole-run flag (whatweb:342-393 read at recon stage 0b)"),
        plan_constraints={"source_evidence_id": "HTTP-0123456789ab", "port": 8080},
        plan_target="10.87.0.10",
        json_output=True, stdout_cap=256 * KIB, stderr_cap=STDERR_CAP,
        trusted_bools=("untrusted_content", "parsed"),
        trusted_ints=("plugin_count",),
        trusted_constants={"action": "http.fingerprint"},
    ),
}
