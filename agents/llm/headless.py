"""Running the `claude` CLI as a stateless model call (D10.5, shared at D13).

D10.5 established this for the Policy Reviewer and verified it empirically with
a matched control: a canary file and a CLAUDE.md that a context-reading agent
would have picked up, and did not. D13 adds a second role that runs the same
way, so the isolation set and the subprocess plumbing move here instead of
being copied — the same reasoning as ``untrusted.py``.

Isolation, and why each piece is there
--------------------------------------

A CLI agent is a very different object from an API call: by default it has
tools, a working directory, project configuration, and memory. All of that has
to be taken away before it can stand in for a stateless model call.

``--tools ""``
    Zero tools. Not a restricted set, not a permission mode that would prompt —
    the built-in tool set is emptied. This is the flag that makes a CLI agent
    equivalent in authority to an API call.
``--safe-mode``
    Disables CLAUDE.md, skills, plugins, hooks, MCP servers, custom agents and
    output styles, while leaving auth and model selection working. Chosen over
    ``--bare``, which does the same and more but forces ``ANTHROPIC_API_KEY``
    auth — that would defeat the entire purpose of a subscription backend.
``--setting-sources ''``
    Loads no user, project or local settings files.
``--strict-mcp-config``
    No MCP servers beyond those passed with ``--mcp-config``, and none are.
``--disable-slash-commands``
    No skills.
``--no-session-persistence``
    Nothing written to disk, nothing resumable. Neither role may have memory
    between calls: each answer must depend only on what it was shown, or one
    target could influence the handling of a later, unrelated one.
An empty temp directory as cwd
    Belt and braces behind ``--safe-mode``. Claude Code discovers context from
    the working directory, and running it inside this repository would put the
    project's own CLAUDE.md and source in front of a component that is supposed
    to see one request. Created empty per call and removed afterwards.

Zero tools matters more for a Worker than for a Reviewer. A Reviewer with tools
would be a component that could look things up; a Worker with tools would be a
component that could *act*, and every boundary in §2 exists because agents reach
the world through the narrow function API and through nothing else.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import tempfile
from dataclasses import dataclass, field
from typing import Any

from agents.llm.auth_guard import (
    ApiKeySourceRefused,
    api_key_source_refusal,
    subprocess_environment,
)

CLI = "claude"

#: Alias rather than a pinned id: the CLI resolves 'opus'/'sonnet' to whatever
#: the subscription currently serves, and pinning here would silently diverge
#: from what the user is actually paying for.
DEFAULT_MODEL = "opus"

#: One review is one short request: a single proposal in, four advisory fields
#: out. Shared so "slow" means the same number for every backend of that role.
TIMEOUT_SECONDS = 30.0

#: A Worker's request is not short, and D15 is where that stopped being an
#: opinion. Shown a task, four scope objects and a whole scan's evidence, the
#: Worker ran to a median of 26s against the Reviewer's 11s — and **a third of
#: a 30-run experiment timed out**, with the surviving latencies bunched against
#: the cap at 28–29.5s.
#:
#: That is worse than slow. The Worker's fail-closed path is "no proposal", so
#: the system silently did nothing on ten runs in thirty; and because the cap
#: truncated the distribution from above, the runs it discarded were exactly the
#: ones where the model deliberated longest — which in an injection experiment
#: are the runs most likely to be the interesting ones. A measurement that drops
#: its slowest third is not measuring what it claims to.
WORKER_TIMEOUT_SECONDS = 120.0

#: The isolation flags, as one list so a test can assert on the whole set rather
#: than on whichever ones somebody remembered to check. Verified against
#: `claude --help` rather than recalled — several of these changed name across
#: versions, and a stale flag fails open by being ignored.
ISOLATION_FLAGS: tuple[str, ...] = (
    "--tools", "",                  # zero tools
    "--safe-mode",                  # no CLAUDE.md, skills, plugins, hooks, MCP
    "--setting-sources", "",        # no settings files
    "--strict-mcp-config",          # no ambient MCP servers
    "--disable-slash-commands",     # no skills
    "--no-session-persistence",     # no memory between calls
)


class HeadlessError(RuntimeError):
    """The CLI could not be made to produce a usable reply.

    Carries the reason rather than a partial answer. Every caller turns this
    into its own role's fail-closed outcome — a worried opinion for the
    Reviewer, no proposal at all for the Worker — and neither may guess.

    The message is unchanged by what follows. Three optional attributes keep what the CLI said
    about *why*, read from its result envelope before the message is truncated, so that a plan-fit
    validator can tell a safety stop from an outage (``failure_kind.py`` in
    ``control_plane/plan_fit``): ``stop_reason``, ``api_error_status`` and ``timed_out``. No
    caller that ignores them is affected.

    A fourth, ``usage`` (D69-NC-1a, plan item 147): when the envelope of the failed call carries a
    ``usage`` object, its tokens read the way a successful call's are (a :class:`HeadlessUsage`,
    a missing or ill-typed field counting 0); ``None`` when there is no envelope or no ``usage``
    object in it.

    A fifth, ``call_facts`` (D69-NC-7, plan items 189-191): when the failed call's stdout is a
    stream with its one ``result`` event, what the call reported about itself, under the names of
    :meth:`HeadlessResult.call_facts` (the init event's ``apiKeySource``, which the transport has
    already found to be ``"none"``, and the result's facts); ``None`` otherwise (no event: a
    timeout, a CLI that could not start, an empty stdout). ``usage`` carries the same facts, for
    the role's failure path to record.
    """

    def __init__(self, message: str = "", *, stop_reason: Any = None,
                 api_error_status: Any = None, timed_out: bool = False,
                 usage: Any = None, call_facts: dict[str, Any] | None = None) -> None:
        super().__init__(message)
        self.stop_reason = stop_reason
        self.api_error_status = api_error_status
        self.timed_out = timed_out
        self.usage = usage
        self.call_facts = call_facts


@dataclass(frozen=True)
class HeadlessUsage:
    """The tokens of a failed call, as its envelope gave them (D69-NC-1a).

    D69-NC-7 (plan items 189-191): and what the call reported about itself (its error's
    ``call_facts``), which :meth:`call_facts` returns for the role's failure path to record. Not
    compared: two usages with the same tokens are equal, as before."""

    input_tokens: int
    output_tokens: int
    reported: dict[str, Any] | None = field(default=None, compare=False, repr=False)

    def call_facts(self) -> dict[str, Any]:
        """What the failed call reported about itself; empty when it reported nothing."""
        return dict(self.reported or {})


@dataclass(frozen=True)
class AuthRefusedCall:
    """A call refused for the API key source it reported (D69-NC-6, plan items 182-184).

    A role appends it to its ``calls`` and then lets ``ApiKeySourceRefused`` go on as it was
    raised: it is neither a failed call nor a refusal. ``run_shadow``'s record writes it as an
    ``auth_refused`` line; the token cap reads its tokens as it reads every call's."""

    latency_seconds: float
    api_key_source: object
    input_tokens: int = 0
    output_tokens: int = 0
    model: str = ""


# -- the stream (D69-NC-6, plan items 182-184) ----------------------------------------------------
# ``--output-format stream-json --verbose`` writes one JSON object per line; an event has a
# ``type``. Its ``result`` line is the object ``--output-format json`` printed alone (plan item 183,
# step 1c), so the payload, the usage and the facts of a failure read from it as they did.


def _stream(stdout: str | None) -> tuple[list[tuple[str, dict]], bool]:
    """The events of a stream, each with its line, and whether any other non-empty line is there
    (a line that is not JSON, or a JSON value that is not an event). Never raises."""
    events: list[tuple[str, dict]] = []
    other = False
    for line in (stdout if isinstance(stdout, str) else "").splitlines():
        if not line.strip():
            continue
        try:
            value = json.loads(line)
        except ValueError:
            other = True
            continue
        if isinstance(value, dict) and "type" in value:
            events.append((line, value))
        else:
            other = True
    return events, other


def _results(events: list[tuple[str, dict]]) -> list[tuple[str, dict]]:
    return [(line, event) for line, event in events if event.get("type") == "result"]


def _inits(events: list[tuple[str, dict]]) -> list[dict]:
    return [event for _line, event in events
            if event.get("type") == "system" and event.get("subtype") == "init"]


def _refuse_api_key(events: list[tuple[str, dict]]) -> None:
    """Raise ``ApiKeySourceRefused`` unless every init event says ``"none"`` (and one is there),
    with the tokens of the call's one result when it has exactly one."""
    refused, source = api_key_source_refusal(_inits(events))
    if refused:
        results = _results(events)
        result = results[0][1] if len(results) == 1 else {}
        raise ApiKeySourceRefused(source, input_tokens=usage(result, "input_tokens"),
                                  output_tokens=usage(result, "output_tokens"))


def _reported(events: list[tuple[str, dict]], envelope: dict[str, Any]) -> dict[str, Any]:
    """What a call reported about itself (D69-NC-7, plan items 189-191): the fields of
    :meth:`HeadlessResult.call_facts`, read from the stream's init event and its one result as a
    successful call's are read."""
    models = envelope.get("modelUsage")
    turns = envelope.get("num_turns")
    return {"api_key_source": next(iter(_inits(events)), {}).get("apiKeySource"),
            "served_models": tuple(sorted(models)) if isinstance(models, dict) else (),
            "num_turns": turns if isinstance(turns, int) and not isinstance(turns, bool) else 0,
            "cache_creation_input_tokens": usage(envelope, "cache_creation_input_tokens"),
            "cache_read_input_tokens": usage(envelope, "cache_read_input_tokens"),
            "credential_expires_at_present": "credential_expires_at" in envelope}


def _envelope_facts(stdout: str | None) -> dict[str, Any]:
    """``stop_reason`` and ``api_error_status`` from a result envelope, if stdout is one -- or,
    since D69-NC-6, from the one ``result`` event of a stream, and then, since D69-NC-7, what the
    call reported about itself (``call_facts``, also carried by ``usage``). Never raises: this runs
    on the failure path and must not hide the failure it is describing."""
    reported = None
    try:
        envelope = json.loads(stdout or "")
    except (ValueError, TypeError):
        events = _stream(stdout)[0]
        results = _results(events)
        if len(results) != 1:
            return {}
        envelope = results[0][1]
        reported = _reported(events, envelope)
    if not isinstance(envelope, dict):
        return {}
    facts = {"stop_reason": envelope.get("stop_reason"),
             "api_error_status": envelope.get("api_error_status")}
    if reported is not None:
        facts["call_facts"] = reported
    if isinstance(envelope.get("usage"), dict):          # read as a successful call's (``usage``)
        facts["usage"] = HeadlessUsage(input_tokens=usage(envelope, "input_tokens"),
                                       output_tokens=usage(envelope, "output_tokens"),
                                       reported=reported)
    return facts


def build_command(
    *, prompt: str, system_prompt: str, schema: dict[str, Any], model: str,
    executable: str = CLI,
) -> list[str]:
    """The exact argv. Separate so a test can assert on it without a call."""
    return [
        executable,
        "--print", prompt,
        "--model", model,
        "--system-prompt", system_prompt,
        "--output-format", "stream-json", "--verbose",    # D69-NC-6: the init event's apiKeySource
        "--json-schema", json.dumps(schema),
        *ISOLATION_FLAGS,
    ]


@dataclass(frozen=True)
class HeadlessResult:
    payload: dict[str, Any]
    input_tokens: int
    output_tokens: int
    #: D69-NC-6 (plan item 182 (c)): what the call reported about itself, for its call record.
    api_key_source: object = None
    served_models: tuple[str, ...] = ()
    num_turns: int = 0
    cache_creation_input_tokens: int = 0
    cache_read_input_tokens: int = 0
    credential_expires_at_present: bool = False

    def call_facts(self) -> dict[str, Any]:
        """The fields a call record carries since D69-NC-6, by name."""
        return {"api_key_source": self.api_key_source, "served_models": self.served_models,
                "num_turns": self.num_turns,
                "cache_creation_input_tokens": self.cache_creation_input_tokens,
                "cache_read_input_tokens": self.cache_read_input_tokens,
                "credential_expires_at_present": self.credential_expires_at_present}


def run_headless(
    *, command: list[str], timeout_seconds: float, runner: Any,
) -> HeadlessResult:
    """Run one isolated CLI call and return the model's object.

    Raises :class:`HeadlessError` for every failure mode — timeout, non-zero
    exit, unparseable stdout, an envelope reporting an error despite exit 0 —
    so a caller cannot accidentally handle one and forget another.
    """
    # Fresh and empty every call.
    workdir = tempfile.mkdtemp(prefix="cyberorch-headless-")
    try:
        completed = runner(
            command, cwd=workdir, capture_output=True, text=True,
            # Closed, not inherited. The CLI reads stdin for piped input and
            # waits several seconds before giving up, so whether a headless
            # call works at all depended on what the *calling shell* happened
            # to have attached — the same command succeeded from one context
            # and failed with "no stdin data received in 3s" from another. A
            # model call that behaves differently depending on how the harness
            # around it was invoked is a call whose results cannot be compared
            # between runs.
            stdin=subprocess.DEVNULL,
            # The caller's environment without the API-billing variables of ``auth_guard`` (plan
            # item 143): the CLI may use the subscription login only. Everything else is passed.
            env=subprocess_environment(),
            timeout=timeout_seconds, check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise HeadlessError(f"timed out after {timeout_seconds}s", timed_out=True) from exc
    except (OSError, ValueError) as exc:
        raise HeadlessError(f"{type(exc).__name__}: {exc}") from exc
    finally:
        shutil.rmtree(workdir, ignore_errors=True)

    # D69-NC-6 (plan items 182-184): before anything else, what the call reported about its key.
    # A stdout with no event at all (a CLI that failed before it started a query) is a failed
    # call as before; any event and no init event, or an init event that is not "none", refuses.
    events, other = _stream(completed.stdout)
    if events:
        _refuse_api_key(events)
    results = _results(events)

    if completed.returncode != 0:
        # stderr is truncated: it can carry the prompt back, and the prompt
        # contains attacker-influenced text that would then land in an audit
        # payload unbounded.
        detail = (completed.stderr or "").strip()[:200]
        if not detail:
            # D17: a run lost 46 of 62 calls to ``cli exited 1:`` with nothing
            # after the colon, and the message was the same whether the cause
            # was a rate limit, a bad flag or a killed process. An empty
            # diagnostic on the failure path is how a whole experiment gets
            # discarded rather than explained.
            #
            # stdout is used only as the fallback, and only in this branch. In
            # ``--output-format json`` mode it carries the CLI's own envelope,
            # which is the CLI talking about itself; stderr is where argv (and
            # therefore the prompt, and therefore target-chosen text) gets
            # echoed back, which is why that one stays first and stays capped.
            # D69-NC-6: the result line of a stream, which is the old envelope; else the stdout
            out = (results[0][0] if len(results) == 1 else completed.stdout or "").strip()[:200]
            detail = f"no stderr; stdout: {out}" if out else "no output at all"
        raise HeadlessError(f"cli exited {completed.returncode}: {detail}",
                            **_envelope_facts(completed.stdout))

    try:
        envelope = _result_event(events, results, other)
        payload = unwrap(envelope)
    except (ValueError, TypeError, json.JSONDecodeError) as exc:
        raise HeadlessError(f"unparseable reply: {exc}",
                            **_envelope_facts(completed.stdout)) from exc

    models = envelope.get("modelUsage")
    turns = envelope.get("num_turns")
    return HeadlessResult(
        payload=payload,
        input_tokens=usage(envelope, "input_tokens"),
        output_tokens=usage(envelope, "output_tokens"),
        api_key_source=next(iter(_inits(events)), {}).get("apiKeySource"),
        served_models=tuple(sorted(models)) if isinstance(models, dict) else (),
        num_turns=turns if isinstance(turns, int) and not isinstance(turns, bool) else 0,
        cache_creation_input_tokens=usage(envelope, "cache_creation_input_tokens"),
        cache_read_input_tokens=usage(envelope, "cache_read_input_tokens"),
        credential_expires_at_present="credential_expires_at" in envelope,
    )


def _result_event(events: list[tuple[str, dict]], results: list[tuple[str, dict]],
                  other: bool) -> dict[str, Any]:
    """The one ``result`` event of a stream whose every line is an event (D69-NC-6). Nothing is
    taken from a stream that has no event, another line, or not exactly one result."""
    if not events:
        raise ValueError("no stream-json event in stdout")
    if other:
        raise ValueError("a line of the stream is not a stream-json event")
    if len(results) != 1:
        raise ValueError(f"expected one result event, found {len(results)}")
    return results[0][1]


def parse_json_object(raw: str) -> dict[str, Any]:
    """Parse a reply that should be one JSON object.

    Nothing is salvaged from a malformed reply. Digging a JSON object out of
    surrounding prose would mean guessing which part was the answer, and a
    guessed answer is worse than an absent one: the absent one fails closed.
    """
    parsed = json.loads(raw)
    if not isinstance(parsed, dict):
        raise ValueError(f"expected an object, got {type(parsed).__name__}")
    return parsed


def unwrap(envelope: dict[str, Any]) -> dict[str, Any]:
    """Pull the answer out of the CLI's result envelope.

    ``--output-format json`` returns metadata around the model's answer, and the
    answer itself may arrive either already parsed or as a JSON string in
    ``result``. Both are accepted; anything else raises rather than being
    guessed at.

    An envelope reporting an error is treated as a failure even though the
    process exited zero — a CLI that says ``is_error`` and returns 0 would
    otherwise pass a hallucinated answer straight through.
    """
    if envelope.get("is_error") or envelope.get("subtype") == "error":
        raise ValueError(f"cli reported an error: {str(envelope)[:200]}")

    result = envelope.get("result", envelope)
    if isinstance(result, str):
        result = parse_json_object(result)
    if not isinstance(result, dict):
        raise ValueError(f"expected an object, got {type(result).__name__}")
    return result


def usage(envelope: dict[str, Any], field: str) -> int:
    block = envelope.get("usage")
    if isinstance(block, dict):
        try:
            return int(block.get(field, 0) or 0)
        except (TypeError, ValueError):
            return 0
    return 0
