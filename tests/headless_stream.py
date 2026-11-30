"""The stdout of a headless call as CLI 2.1.332 writes it with ``--output-format stream-json
--verbose`` (D69-NC-6, plan items 182-184), for the tests' fake runners.

``stream(envelope)`` is what ``json.dumps(envelope)`` was when the transport read
``--output-format json``: the same object, now the stream's ``result`` line, after an ``init`` line
that reports ``apiKeySource`` (``"none"`` unless a test says otherwise).
"""

from __future__ import annotations

import json
from typing import Any


def stream(envelope: dict[str, Any], *, api_key_source: str = "none", init: bool = True) -> str:
    lines = []
    if init:
        lines.append(json.dumps({"type": "system", "subtype": "init",
                                 "apiKeySource": api_key_source}))
    lines.append(json.dumps(dict(envelope, type="result")))
    return "\n".join(lines) + "\n"
