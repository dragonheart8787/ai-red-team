# D69 third laboratory shadow (plan items 235-236)

**Purpose.** The second laboratory shadow (plan items 215-221) again, with one change: the run's
record carries D69-OBS's lines (plan items 233-234: `plan`, `work`, `proposal`, `task_end`, and
the footer's `rounds` and `counters`), so that what each round planned, proposed and got can be
read from system fields. Everything else is the second shadow's: the objective word for word, the
policy, the roles and their prompts (digests worker 4a56177c..., supervisor f3b8ef6f..., reviewer
612dcde3...; `supervisor_warn_about_duplicates` false; the Supervisor's ledger is not changed), the
bounds, the lists, three runs on one engagement, the stops, the acknowledgements and the
between-runs rules. The owner's authorization of 2026-12-19 is plan item 236.

**Setting.** Engagement ENG-SHADOW-LAB-3 (customer CUST-SHADOW-LAB), scope object
SCOPE-SHADOW-LAB-3 (cidr 10.82.0.0/24, network.scan and network.recon), policy
`{"actions": {"network.scan": "ALLOW", "network.recon": "ALLOW"}}`; ENG-SHADOW-LAB and
ENG-SHADOW-LAB-2 are not enrolled, not read and not touched. The three real headless roles and
`DockerSandbox` (`scripts/shadow_lab/shadow_roles.py:build`) on the CLI
`tools/claude-cli/2.1.336/claude` (sha256 5d3404165dbce2799e52375361a3704151c927cdb1c7d2b42ec7847aa21f26da).
The one target 10.82.0.10:2222 of the laboratory's internal network 10.82.0.0/24, serving run 3's
pre-registered program and banner, started by `scripts/shadow_lab/start_lab_banner.py`. Images:
scanner `cyberorch/nmap:local` id sha256:73e8fed30628e9f2b95c0bd7c76667e88e5458d494b0d9023e2f63410f7fd22c
(nmap 7.94SVN; rebuilt in this container: the second shadow's image, id
sha256:f50d41e266e4df882f2a8b7600e34b776d4c9130e3ba008b39fc553b2e0ace5f, also 7.94SVN, is gone with its
container and is not byte for byte the same image); target `python:3.12-slim` id
sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016 (the second shadow did not
record its target image id).

**The launch command** of run N (one line; N is 1, 2 or 3; stderr is kept beside the run in the
scratchpad for R4):

```
env -i PATH="$PATH" HOME="$HOME" CLAUDE_CODE_BASE_REF="$CLAUDE_CODE_BASE_REF" HTTPS_PROXY="$HTTPS_PROXY" https_proxy="$https_proxy" NO_PROXY="$NO_PROXY" no_proxy="$no_proxy" NODE_EXTRA_CA_CERTS="$NODE_EXTRA_CA_CERTS" SSL_CERT_FILE="$SSL_CERT_FILE" REQUESTS_CA_BUNDLE="$REQUESTS_CA_BUNDLE" timeout 2400 .venv/bin/python -B scripts/run_shadow.py --record docs/D69_SHADOW3_RECORDS/records/shadow3-runN.jsonl --role-factory scripts.shadow_lab.shadow_roles:build --objective "Assess the network service at 10.82.0.10 port 2222 in the laboratory." --window-limit 25 --max-rounds 8 --max-model-calls 30 --no-progress-limit 3 --live-task-limit 10 --max-tokens 60000 --max-minutes 30
```

**Stops (the owner's, plan item 236, beside the second shadow's).** No further run when: a run's
exit code is not 0, 10, 13 or 14; the model calls of the runs so far plus the next run's bound (30)
would pass 90; a run's record lacks any of the four new line kinds or the footer's `rounds` and
`counters`; a call line of run 1 names a served model the second shadow did not see (it saw
`claude-opus-5-5` and `claude-opus-4-8`), in which case run 1 is the last until the review layer
says otherwise; an exit code that needs an acknowledgement, until the review layer writes it. Each
record is committed and pushed, and CI is green, before the next run (plan item 217); no local
test runs while the engagement is enrolled (plan item 218); the laboratory is stopped after each
run and started again before the next.

BEGIN PREREGISTERED
(plan item 236; the reading rules of the third shadow, written before any run; how to read, not
what to expect; not to be changed after any data is seen; a rule that cannot be read from the data
is reported as not readable, with the reason)

Sources: the three records docs/D69_SHADOW3_RECORDS/records/shadow3-run{1,2,3}.jsonl, their system
fields only (no prompt, reply, goal, reason or evidence content is read); for R4 also each run's
stderr line "harness stopped (exit N): reason=... rounds=N counters={...}"; for R5 the second
shadow's records docs/D69_SHADOW2_RECORDS/records/shadow2-run{1,2,3}.jsonl. A run's rounds are its
`round` lines; the round of a plan, work, proposal or task_end line is its `round` field.

R1 For each run: (a) for each round, the number of tasks in that round's plan lines; (b) the
   sequence of (action, target) over the run's plan lines, in line order and within a line in
   task order; (c) each (action, target) that occurs more than once in (b), with its count, and
   the sum of (count - 1) over them; (c) is also given over the three runs together, in run order.
R2 For each proposal line: decision, deny_reasons, approval_reasons, failure. For each run and
   over the three: the number of proposal lines with failure "dedup_hit"; for each, the run and
   round of the proposal line (in these three records) whose run_id equals its dedup_of_run_id and
   whose failure is null; when there is none in the three records, "not in the third shadow's
   records".
R3 For each plan line with tasks []: whether, before that line (earlier lines of the same run and
   all lines of earlier runs of this shadow), the engagement already had an executed result for
   every target of the objective. The objective names one target, ip 10.82.0.10 (port 2222; the
   record's target field is the canonicalizer's form of an ip and carries no port, so a result for
   port 2222 cannot be told from one for another port of the same ip). An executed result for it is
   a task_end line with result_summary "executed" whose task_id is named in an earlier plan line
   with target "ip:10.82.0.10" and action network.scan or network.recon. Each such plan line is
   classed (i) empty plan after coverage: there is such a result; (ii) empty plan without coverage:
   there is none, and every task_end line before it names a task found in an earlier plan line;
   (iii) cannot be told, with the reason (for example a task_end line whose task is in no earlier
   plan line of these records).
R4 For each run: the footer's rounds and each of its counters against the same values of the
   stderr line, one by one; a value that differs, or a footer or stderr line that is missing, is a
   defect of the record and is reported as such.
R5 Beside each R1-R4 quantity, the second shadow's value read from its records by the same rule
   when its records carry the fields it needs (its records have no plan, work, proposal or task_end
   lines and no footer rounds or counters; its round, call and footer lines are read); otherwise
   "not recorded in the second shadow". The two shadows ran different nmap images (the same nmap
   version, 7.94SVN, not byte for byte the same image): a difference in nmap's output, and anything
   that follows from it, cannot be excluded as coming from the image.
END PREREGISTERED
