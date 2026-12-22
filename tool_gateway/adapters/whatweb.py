"""http.fingerprint: whatweb, in file mode, on one response web.get already fetched.

Recon batch 2 (plan items 262, 265, 266; docs/ADR_WHATWEB.md). whatweb is deferred as a network
tool (it sets VERIFY_NONE on every HTTPS path, plan item 262), so it never talks to a target: the
owner's option 乙 is two actions. web.get fetches through the egress proxy as it always has; this
action takes that run's evidence (``source_evidence_id``) and hands whatweb the response the
evidence already holds, written by the control plane to a file mounted read-only at
``/work/response.http``, in a container with no network at all.

What lives where:

* this module: the target (a full http(s) URL normalized exactly as web.get normalizes it,
  ``_http.request_target``), the fixed argv, the view;
* ``dispatch.dispatch_fingerprint``: every check of the source evidence (same engagement, made by
  a web.get run that succeeded and was not truncated, that run's URL equal to this one, the raw
  artifact's sha256 equal to the recorded one), the preprocessing of the raw artifact
  (:func:`response_from_raw` here, called there), the temporary file, the container;
* the fingerprint holds the source's sha256 (``execution_context``) and whatweb's version
  (``tool_version``), so another response is another execution.

Measured on the image (plan item 265): whatweb exits 0 whatever the file holds; a file that is not
an HTTP response gives ``"http_status": null`` and no plugins, so exit code says nothing, and
:func:`scan_incomplete_reason` is what makes such a run FAILED.
"""

from __future__ import annotations

import json
import re
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from tool_gateway.adapters import _http

TOOL = "whatweb"
ACTION = "http.fingerprint"
IMAGE = "cyberorch/whatweb:local"

#: Pinned exactly, and kept equal to build_whatweb_image.sh's defaults (a test reads both).
#: ``tool_version()`` returns the version and never runs a binary on the control-plane host.
WHATWEB_VERSION = "0.6.4"
WHATWEB_COMMIT = "d279d93042d034f3fd29d5a893d44ccc0595d3f8"

# K2b1: what the sandbox keeps of this tool's output (tests/tool_rows.py holds the same numbers).
# One response, a few dozen plugins at most: kilobytes. Not measured beyond the lab.
STDOUT_CAP_BYTES = 256 * 1024
STDERR_CAP_BYTES = 256 * 1024
#: The view keeps no raw excerpt, so nothing bounds the caps from below.
VIEW_EXCERPT_CHARS = 0
#: stdout is one JSON document (``--log-json=-``); a cut one cannot be read.
JSON_OUTPUT = True

#: Reads a file the control plane wrote; touches no host.
WRITES_DATA = False
CHANGES_STATE = False

#: The owner's decision (recon batch 2): classification follows web.get. The response whatweb
#: reads is the web.get response, the whole document data_class describes; authz.rego names the
#: action in requires_known_classification.
KNOWN_CLASSIFICATION = "required"

#: No network at all, so nothing to proxy.
REQUIRES_PROXY = False

#: Its own path: the source checks, the temporary file and a no-network container.
NEEDS_DISPATCH = "dispatch_fingerprint"

#: Where the response is mounted, read-only, as one file.
CONTAINER_RESPONSE_PATH = "/work/response.http"

#: Ruby has no -I. ``--disable=rubyopt`` makes ruby ignore RUBYOPT; RUBYLIB and the gem paths come
#: only from the environment, and the sandbox passes the container none but the image's own. The
#: program is named by its real path and run by ruby itself, so neither the shebang's
#: ``/usr/bin/env ruby`` nor a PATH lookup is involved.
RUBY = "/usr/local/bin/ruby"
PROGRAM = "/usr/share/whatweb/whatweb"
COMMAND = (
    RUBY, "--disable=rubyopt", PROGRAM,
    "-a", "1", "--follow-redirect=never", "--max-redirects", "0", "--color=never", "--quiet",
    "--log-json=-", CONTAINER_RESPONSE_PATH,
)

TOOL_STOP_GRACE_SECONDS = 5

#: A web.get evidence id: ``dispatch.EVIDENCE_PREFIX`` gives curl "HTTP".
_SOURCE_EVIDENCE_ID = re.compile(r"^HTTP-[0-9a-f]{12}$")
#: Not used for TLS here (nothing connects); request_target wants one to accept an https URL.
_NO_TLS_IN_THIS_RUN = "/nonexistent/http-fingerprint-makes-no-connection"

#: The view's whitelist and its bounds.
MAX_PLUGINS = 64
MAX_NAME_CHARS = 64
MAX_VALUES = 8
MAX_VALUE_CHARS = 64

#: The raw artifact of a run (dispatch.evidence_raw), untruncated.
STDOUT_MARK = "--- stdout ---\n"
STDERR_MARK = "\n--- stderr ---\n"
#: The status line a response must start with, after the CONNECT reply is removed.
STATUS_LINE = re.compile(r"^HTTP/1\.[01] \d{3} ")
#: Evidence from before R41 (plan item 263): the proxy's own Server header.
PROXY_SERVER = re.compile(r"server:\s*cyberorch-egress-proxy/", re.I)
#: A response the proxy made itself (a refusal), not the target's.
PROXY_REFUSAL = re.compile(r"x-cyberorch-refusal", re.I)

UNPARSABLE = "whatweb_output_unparsable"


class AdapterError(ValueError):
    """The capability cannot be turned into a run of this tool."""


class SourceRefused(ValueError):  # noqa: N818 - the name says what happened
    """The source evidence may not be fingerprinted. The message says why; it never quotes the
    response."""


@dataclass(frozen=True)
class WhatwebPlan:
    """What will actually be executed, before it is executed."""

    command: tuple[str, ...]
    url: str
    source_evidence_id: str
    max_duration_seconds: int

    def as_params(self) -> dict[str, Any]:
        """Normalized parameters for the §7 fingerprint. The source's sha256 is in the execution
        context (dispatch), so the same URL over another response is another execution."""
        return {"url": self.url}


def tool_version() -> str:
    """The pinned version, for the §7 fingerprint. Never a host probe."""
    return f"{TOOL}-{WHATWEB_VERSION}"


def tool_deadline(max_duration_seconds: int) -> int:
    """whatweb has no whole-run flag; the sandbox's deadline helper is the bound."""
    return max(1, max_duration_seconds - TOOL_STOP_GRACE_SECONDS)


def target_url(constraints: Mapping[str, Any], target: str) -> str:
    """The URL web.get would have fetched for the same target and constraints."""
    return _http.request_target(constraints, target, default_port=80,
                                ca_cert_path=_NO_TLS_IN_THIS_RUN)[4]


def build_plan(
    *, constraints: Mapping[str, Any], budget: Mapping[str, Any], target: str,
) -> WhatwebPlan:
    """The fixed command, the URL, and the source evidence id (checked for shape here, and
    against the database by dispatch)."""
    source = constraints.get("source_evidence_id")
    if not isinstance(source, str) or not _SOURCE_EVIDENCE_ID.match(source):
        raise AdapterError(
            "http.fingerprint needs source_evidence_id, the id of a web.get evidence row "
            "(HTTP-<12 hex>)")
    try:
        url = target_url(constraints, target)
    except _http.AdapterError as exc:
        raise AdapterError(str(exc)) from exc
    max_duration = int(budget.get("max_duration_seconds", 60))
    if max_duration <= 0:
        raise AdapterError("max_duration_seconds must be positive")
    return WhatwebPlan(command=COMMAND, url=url, source_evidence_id=source,
                       max_duration_seconds=max_duration)


def response_from_raw(raw: bytes) -> bytes:
    """The HTTP response a web.get raw artifact holds, or :class:`SourceRefused`.

    The raw artifact is ``$ <command>`` / ``--- stdout ---`` / stdout / ``--- stderr ---`` /
    stderr (dispatch.evidence_raw). The stderr marker must occur exactly once: a response that
    contains it could otherwise move where stdout is taken to end. The proxy's CONNECT reply is
    removed with R41's own function; what is left must start with an HTTP/1.0 or 1.1 status line.
    Refused also: anything carrying the proxy's own Server header (evidence from before R41) or
    its refusal header.
    """
    try:
        text = raw.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        raise SourceRefused("the raw artifact is not UTF-8") from None
    first, sep, rest = text.partition("\n")
    if not sep or not first.startswith("$ ") or not rest.startswith(STDOUT_MARK):
        raise SourceRefused("the raw artifact is not a web.get run's stdout and stderr")
    if text.count(STDERR_MARK) != 1:
        raise SourceRefused("the stderr marker does not occur exactly once")
    if PROXY_SERVER.search(text):
        raise SourceRefused("the response carries the egress proxy's own Server header")
    if PROXY_REFUSAL.search(text):
        raise SourceRefused("the response is the egress proxy's refusal")
    stdout = rest[len(STDOUT_MARK):].split(STDERR_MARK, 1)[0]
    response = _http.strip_connect_reply(stdout)
    if not STATUS_LINE.match(response):
        raise SourceRefused("the response does not start with an HTTP/1.0 or 1.1 status line")
    return response.encode("utf-8")


def _entry(stdout: str) -> Mapping[str, Any] | None:
    """The one entry whatweb wrote for the one file, or None."""
    try:
        document = json.loads(stdout)
    except ValueError:
        return None
    if not isinstance(document, list) or len(document) != 1:
        return None
    entry = document[0]
    if not isinstance(entry, Mapping):
        return None
    status = entry.get("http_status")
    if not isinstance(status, int) or isinstance(status, bool) or not isinstance(
            entry.get("plugins"), Mapping):
        return None
    return entry


def _values(value: Any) -> list[str]:
    if not isinstance(value, list):
        return []
    return [v[:MAX_VALUE_CHARS] for v in value if isinstance(v, str)][:MAX_VALUES]


def scan_incomplete_reason(stdout: str, stderr: str) -> str | None:
    """Why a run that exited 0 is not a result: whatweb exits 0 on a file it could not read as a
    response, with ``http_status`` null. No entry, more than one, no status: FAILED."""
    return UNPARSABLE if _entry(stdout or "") is None else None


def derive_view(stdout: str, stderr: str, *, target: str | None = None) -> dict[str, Any]:
    """The §4.4 derived view: the status, and per plugin its name, versions, os and certainty.

    Never kept: ``string``, ``account``, ``filepath``, ``module``, ``model``, ``firmware`` (the
    target's own text), whatweb's ``target`` (the file's path) and ``request_config``. ``target``
    is the URL of the evidence the response came from, given by dispatch. Output that cannot be
    read gives a view with ``parsed`` False and no plugins; :func:`scan_incomplete_reason` makes
    that run FAILED.
    """
    entry = _entry(stdout or "")
    view: dict[str, Any] = {
        "untrusted_content": True, "action": ACTION, "target": target,
        "parsed": entry is not None, "http_status": None, "plugins": [], "plugin_count": 0,
    }
    if entry is None:
        return view
    plugins = []
    for name in sorted(k for k in entry["plugins"] if isinstance(k, str))[:MAX_PLUGINS]:
        found = entry["plugins"][name]
        plugin: dict[str, Any] = {"name": name[:MAX_NAME_CHARS]}
        if isinstance(found, Mapping):
            for key in ("version", "os"):
                values = _values(found.get(key))
                if values:
                    plugin[key] = values
            certainty = found.get("certainty")
            if isinstance(certainty, int) and not isinstance(certainty, bool) and (
                    0 <= certainty <= 100):
                plugin["certainty"] = certainty
        plugins.append(plugin)
    view.update(http_status=entry["http_status"], plugins=plugins, plugin_count=len(plugins))
    return view
