"""How much of a tool's output the sandbox keeps (K2b1, plan items 251 and 252).

The sandbox reads each stream of a tool's output as it arrives and keeps it only up to a cap; a
stream that goes over is flagged and the container is killed (``tool_gateway/sandbox.py``). The
caps are declared per adapter -- ``STDOUT_CAP_BYTES``, ``STDERR_CAP_BYTES``, with the
``VIEW_EXCERPT_CHARS`` its derived view keeps and whether its stdout is one ``JSON_OUTPUT``
document -- and :func:`check_adapter` refuses a declaration that is malformed or out of bounds.
The registry runs it for every adapter when it is imported, so a bad cap stops the import.

None of the values is measured. Changing one is an explicit commit (``tests/tool_rows.py`` holds
the same numbers and ``tests/test_sandbox_output_cap.py`` compares them).

This module imports no Docker: the registry imports it, and the registry does not import Docker.
"""

from __future__ import annotations

from typing import Any

#: The ceiling for any stream's cap, and stdout's cap when a caller gives none.
SANDBOX_MAX_OUTPUT_BYTES = 16 * 1024 * 1024

#: Every tool's stderr cap, and stderr's cap when a caller gives none.
DEFAULT_STDERR_CAP_BYTES = 256 * 1024

#: What an HTTP tool's stdout carries besides the body: the response headers.
HTTP_HEADER_ALLOWANCE_BYTES = 65536

#: The actions whose stdout is a body of at most ``HTTP_BODY_MAX_BYTES`` plus headers.
HTTP_ACTIONS = frozenset({"web.get", "web.post"})

#: A character of a view excerpt is at most this many bytes (UTF-8).
_BYTES_PER_CHAR = 4


class OutputCapError(ValueError):
    """An adapter's output-cap declaration is malformed or out of bounds."""


def cap_problem(value: Any) -> str | None:
    """Why ``value`` is not a usable cap, or None."""
    if isinstance(value, bool) or not isinstance(value, int):
        return f"a cap must be an int, not {type(value).__name__}"
    if value <= 0:
        return "a cap must be positive"
    if value > SANDBOX_MAX_OUTPUT_BYTES:
        return f"a cap may not exceed SANDBOX_MAX_OUTPUT_BYTES ({SANDBOX_MAX_OUTPUT_BYTES})"
    return None


def check_adapter(action: str, module: Any) -> None:
    """Raise :class:`OutputCapError` unless ``module``'s declaration for ``action`` is sound."""
    _MISSING = object()
    declared = {name: getattr(module, name, _MISSING) for name in (
        "STDOUT_CAP_BYTES", "STDERR_CAP_BYTES", "VIEW_EXCERPT_CHARS", "JSON_OUTPUT")}
    for name, value in declared.items():
        if value is _MISSING:
            raise OutputCapError(f"{action}: the adapter declares no {name}")
    if not isinstance(declared["JSON_OUTPUT"], bool):
        raise OutputCapError(f"{action}: JSON_OUTPUT must be a bool")
    excerpt = declared["VIEW_EXCERPT_CHARS"]
    if isinstance(excerpt, bool) or not isinstance(excerpt, int) or excerpt < 0:
        raise OutputCapError(f"{action}: VIEW_EXCERPT_CHARS must be an int >= 0")
    for name in ("STDOUT_CAP_BYTES", "STDERR_CAP_BYTES"):
        problem = cap_problem(declared[name])
        if problem is not None:
            raise OutputCapError(f"{action}: {name}: {problem}")
        if declared[name] <= _BYTES_PER_CHAR * excerpt:
            raise OutputCapError(
                f"{action}: {name} must exceed the view's excerpt "
                f"({_BYTES_PER_CHAR} x VIEW_EXCERPT_CHARS = {_BYTES_PER_CHAR * excerpt} bytes)")
    if action in HTTP_ACTIONS:
        body = getattr(module, "HTTP_BODY_MAX_BYTES", _MISSING)
        if body is _MISSING or isinstance(body, bool) or not isinstance(body, int):
            raise OutputCapError(f"{action}: an HTTP adapter must declare HTTP_BODY_MAX_BYTES")
        if declared["STDOUT_CAP_BYTES"] <= body + HTTP_HEADER_ALLOWANCE_BYTES:
            raise OutputCapError(
                f"{action}: STDOUT_CAP_BYTES must exceed HTTP_BODY_MAX_BYTES + "
                f"{HTTP_HEADER_ALLOWANCE_BYTES} ({body + HTTP_HEADER_ALLOWANCE_BYTES} bytes)")
