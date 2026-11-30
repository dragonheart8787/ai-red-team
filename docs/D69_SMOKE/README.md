# D69 smoke test (plan items 182-188)

**Purpose.** One run of `scripts/run_shadow.py` under the smoke registration (plan item 186): the
real Worker (`ClaudeCodeHeadlessWorker`, the default model) called on the subscription login of
the implementer's cloud container, at most twice, with a scripted Supervisor and Reviewer and a
sandbox that raises `NotStarted` (`scripts/shadow_lab/smoke_roles.py`), so that no scan is
dispatched and no container starts. It answers item 158's entry condition: that a real call
reports, from the call itself, that no API key was used (item 182). The owner authorized it in
item 169 (d); there is one run and no second one.

**The launch command** (one line):

```
env -i PATH="$PATH" HOME="$HOME" CLAUDE_CODE_BASE_REF="$CLAUDE_CODE_BASE_REF" HTTPS_PROXY="$HTTPS_PROXY" https_proxy="$https_proxy" NO_PROXY="$NO_PROXY" no_proxy="$no_proxy" NODE_EXTRA_CA_CERTS="$NODE_EXTRA_CA_CERTS" SSL_CERT_FILE="$SSL_CERT_FILE" REQUESTS_CA_BUNDLE="$REQUESTS_CA_BUNDLE" timeout 900 .venv/bin/python -B scripts/run_shadow.py --record docs/D69_SMOKE/records/smoke-run1.jsonl --role-factory scripts.shadow_lab.smoke_roles:build --objective "D69 smoke test" --window-limit 25 --max-rounds 2 --max-model-calls 6 --no-progress-limit 2 --live-task-limit 2 --max-tokens 20000 --max-minutes 10
```

**OUTCOMES (defined before the run; plan item 186).** (S1) confirmed: at least one `call` line
with role `worker`, `failed` false and `api_key_source` "none", and no `auth_refused` line; this is
item 158's entry condition. (S2) refused: any `auth_refused` line -- a call reported an API key's
source, or reported none; no further model call is made, and it is reported to the owner. (S3)
inconclusive: no successful Worker call (for example, every call a transport failure); item 158's
entry condition is not met. Recorded as they are, with no expectation: the exit code,
`served_models`, `num_turns`, the cache tokens, `credential_expires_at_present`, the action and
target the Worker proposed, `propose_action`'s decision and `dispatch_state`. Whatever the outcome,
S1, S2 or S3, there is no second run; another needs the owner's new authorization. A stop event
(exit 15, for example `unapproved_target`) is a valid result, recorded as it is. No container
starts, checked: `docker ps -a` and `docker network ls` before and after the run are the same; no
`tool_runs` row is `succeeded`; there is no `evidence` row.

`records/` holds the run's record and `acks/` an acknowledgement, if the exit code asks for one
(written by the review layer).
