# ai-red-team

**Policy-Aware Multi-Agent Cybersecurity Orchestration Platform**

AI roles plan and propose; a deterministic control plane decides what runs. No model can
authorize a target, lower a classification, issue a capability or start a tool.

> **Laboratory use only.** The platform has been run against its own laboratory containers and
> nothing else. It is not ready for a real engagement: see [Known gaps](#known-gaps).

**中文摘要**：這是一個由政策控管的多代理資安測試平台。AI 只能提出計畫與提案；能不能執行，由授權登記、
OPA 政策、能力憑證與人工簽核決定。目前只在自建的實驗環境使用，還不適合真實專案；已知的缺口列在下面的
「Known gaps」。

Design of record: [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md). What was decided, built and
measured since, step by step: [`docs/D69_IMPLEMENTATION_PLAN.md`](docs/D69_IMPLEMENTATION_PLAN.md).

## How an action gets to run

1. A **Supervisor** plans a task; a **Worker** turns it into a proposal; a **Reviewer** gives an
   opinion that can only add caution.
2. The control plane puts the target in its canonical form and looks it up in two registries:
   what is authorized (scope objects), and what it is (data classification).
3. **OPA** decides: `ALLOW`, `DENY`, or `HUMAN_APPROVAL`. Nothing said means `DENY`.
4. An approval is a person's **SSH signature** over a document that shows exactly what would run.
5. A short-lived **capability** is issued with a budget, and the tool runs in a container that has
   a route to the authorized range and to nothing else.
6. The raw output is kept with its hash; models see a shortened view of it, marked as untrusted
   data. Each step leaves an audit record.

## Status

| Part | State |
|---|---|
| Kernel: registries, policy, capabilities, sandbox, evidence, audit | built |
| Real model roles (Supervisor, Worker, Reviewer) | built; run only against laboratory targets |
| Harness loop, scheduler, reconciler | built; started by hand, nothing ships running |
| Signed human approval and running what was approved | built |
| Seven registered laboratory shadow runs with real models | done; records in `docs/D69_SHADOW*_RECORDS/` |
| Findings report (read-only, zh and en) | built; example in [`docs/D69_REPORT_DEMO/`](docs/D69_REPORT_DEMO/) |
| Tests against a hostile planner | built; [`docs/D69_GUARD_THREAT_MODEL.md`](docs/D69_GUARD_THREAT_MODEL.md) |
| Closing the gaps those tests pin | not started |
| Exploitation, command and control | not part of this project |

## Tools

One adapter for each action (`tool_gateway/registry.py` is the authority):

| Action | Tool | What it does |
|---|---|---|
| `network.recon`, `network.scan` | nmap | hosts that answer; open TCP ports |
| `dns.resolve` | dnsx | one name, asked of the one name server the capability names |
| `web.get` | HTTP GET | one page, through the egress proxy |
| `web.post` | HTTP POST | one request that changes the target's state |
| `web.render` | Playwright | a page with its scripts, within a request budget |
| `http.fingerprint` | WhatWeb | reads a response already fetched; no network |
| `ad.collect` | BloodHound collector | an AD domain's graph |
| `code.scan` | Semgrep | static analysis of a repository |
| `code.secrets` | Gitleaks | secrets in a repository's history |

To add one, start with [`docs/NEW_TOOL_ONBOARDING.md`](docs/NEW_TOOL_ONBOARDING.md): the threat
model comes before the adapter.

## Known gaps

Tests pin these as they are today; a test with `gap` in its name is **not** a guarantee. The full
list, and what was measured, is in
[`docs/D69_GUARD_THREAT_MODEL.md`](docs/D69_GUARD_THREAT_MODEL.md). The ones to know first:

- **A policy document has no check of its form.** A misspelt key, `network.*: DENY`, or a text
  where a list belongs is published and, in the cases listed there, denies nothing. Check what you
  published: use full action names and lists.
- **`scope_deny` is compared as text.** A denied network does not deny the addresses in it.
- **`scope_allow` has no effect.** What bounds the targets is the registered scope object.
- **A kill switch or a revocation does not stop a container that is already running.** It runs on
  to its deadline.
- **Tool output is not redacted before a model sees it.** Found by reading the code; no test covers
  it yet.

In those tests nothing ran outside the registered scope. They are a finite number of attempts, not
a proof.

## Layout

```
control_plane/
  api/            the pipeline a proposal goes through; approvals and their signed document
  orchestrator/   engagement and task life cycles, dispatch, runs behind the egress proxy
  canonicalizer/  one form for targets; the authorization and the metadata resolver
  registry/       scope_registry.py (typed scope objects) + metadata_registry.py
  policy/         engine.py (OPA client), merge.py and layers.py (policy layers), rego/
  plan_fit/       does a proposal fit its task (recorded; enforcing it is off by default)
  capability/     issuing, lease and re-authorization
  evidence/       immutable raw output + the shortened view models see
  reporting/      the findings report: gate, rules, rendering
  scheduler/      dispatches approved proposals of enrolled engagements
  reconciler/     what a crash or a lapse left behind
  audit/ dedup/ events/ graph/ provenance/ state/ tls/ vault/ web/
agents/fake/      scripted roles for the tests, an adversarial reviewer among them
agents/llm/       the real model roles and the marking of untrusted text
harness/          the loop around the roles: bounds, stops, startup checks, lock
operator_console/ a local web console, simulation mode, loopback only
tool_gateway/     registry, sandbox, egress proxy, deadline helper, adapters/, images/
db/               alembic migrations (the schema's only description), roles.sql
policy_tests/     opa test suites
scripts/          operator commands, drills, and the mutation catalogues (mutations_*.py)
tests/            unit, scenario, stateful (Hypothesis) and structure tests
```

## Database roles (§8.6, §5)

| Role | Used by | Can do |
|---|---|---|
| `migration_owner` | alembic | owns every table; runs DDL |
| `cyberorch_app` | everything at runtime | read/write state; **read-only** on both registries |
| `registry_admin` | Engagement Manager only | `cyberorch_app` plus writes to `scope_registry` and `metadata_registry` |
| `global_auditor` | audit queries | reads `scope = 'global'` audit rows, nothing else |
| `ui_reader` | the web console | `SELECT` only (D29) |
| `credential_admin` | the credential vault | `credential_material` and `credentials`, nothing else |
| `global_policy_admin` | `scripts/manage_global_policy.py` (an operator) | the only writer of global policy layers (5.37) |
| `scheduler_reader` | the scheduler's decision side | three `engagements` columns, a closed-vocabulary view of proposals, the enrollment list and its own state; no content, no audit log (D62) |
| `scheduler_admin` | `scripts/manage_scheduler_enrollment.py` (an operator) | writes the enrollment list, reads nothing else (D62) |
| `scheduler_state_writer` | the scheduler | writes its closed-vocabulary state table, nothing else (D62) |
| `reconciler_reader` | the reconciler's plan side | executes two read functions, nothing else (D64) |
| `reconciler_fn_owner` | nobody (no login) | owns those two functions, so that they run under row policies (D64) |

None of them is a superuser and none carries `BYPASSRLS`, so RLS applies
to all of them. `registry_admin` is a writer, not an administrator: it is
confined to one engagement exactly like `cyberorch_app`, and holds no `DELETE`
anywhere — registry rows are retired with `active = FALSE` so the audit trail
keeps something to point at. (`db/roles.sql` is the authority for the list;
the table above was three rows long until the D63 audit.)

The split exists because §5 calls the two registries the highest value attack
surface in the system: whoever can write them can authorize themselves, or
reclassify a customer database as a static site. With one role, that guarantee
rested on application code choosing not to issue the write.

## Tool sandbox (§8.3)

Tools run in a container attached to a Docker network created `internal` with
the engagement's allowlisted CIDR as its subnet. An internal network gets no
default gateway, so the namespace has a route to the allowlist and to nothing
else: traffic anywhere else fails in the kernel with `ENETUNREACH` before a
packet is built. The container drops every capability, so it cannot add the
route back.

Two things worth knowing before trusting a green test run:

- **A scanner's own report cannot tell you the boundary held.** Under `-Pn`,
  nmap describes a target it has no route to as "host up, port filtered" —
  identical to a firewall in front of a reachable host. Confinement is checked
  with `DockerSandbox.probe_egress`, which asks the kernel.
- **`ENETUNREACH` and `EHOSTUNREACH` are not the same result.** "Network is
  unreachable" means nothing left the namespace; "No route to host" means
  traffic left and the host did not answer. Both read as "no route" in English,
  and conflating them makes a confinement test pass whenever the target is
  simply absent.

The tool image is built from the host's own nmap install
(`make sandbox-image`) rather than pulled, so it works without a registry and
is pinned to what the operator installed.

## Requirements

Python 3.12, PostgreSQL 16, OPA 1.x (Rego v1), Docker, and `nmap` + `ncat` on
the host (for `make sandbox-image`).

## Setup

```bash
make setup          # venv + dev dependencies
make db             # create roles + database, run alembic migrations
make sandbox-image  # the nmap image; the other tools' are tool_gateway/images/build_*.sh
make lint
make test           # opa test + pytest; the whole suite takes more than an hour
```

Run one pytest session at a time: two share the database, and each reports the other's engagements
as left behind. Tests that start a real tool need Docker, the tool's image and the deadline helper
below. CI (`.github/workflows/`) runs the suite twice, as it is shipped and with
`CYBERORCH_TEST_TASK_RELATION_ENFORCE=1`.

## Operator commands

Each prints its own help with `--help`, and its rules are at the top of the file.

| Command | For |
|---|---|
| `python -m operator_console` | the local console: simulated runs, waiting proposals, `deny` |
| `scripts/approvals.py --engagement ENG list` | what waits for a person |
| `scripts/run_approved.py` | the document to sign, and running what was signed |
| `scripts/manage_global_policy.py list` | the global policy layers; publish or retire one |
| `scripts/policy_layers.py` | the policy in force for an engagement |
| `scripts/write_findings_report.py ENG --out DIR --lang zh` | the findings report; only reads |
| `scripts/run_scheduler.py`, `scripts/run_reconciler.py` | the two services, started by hand |

The harness: [`docs/D69_HARNESS_OPERATOR_RUNBOOK.md`](docs/D69_HARNESS_OPERATOR_RUNBOOK.md)
(laboratory engagements only).

### The deadline helper is not in git

Every tool container runs `cyberorch-deadline` as PID 1 (D65-A: it ends the container when the run's
deadline passes, so a tool does not outlive a control plane that died). Its **binaries are built, not
committed** -- `tool_gateway/deadline/bin/` is git-ignored -- and **a checkout does not have them**. Without
them the sandbox refuses every run (`deadline_helper_missing`) and the tests that start a real sandbox
(`tests/test_deadline_sandbox.py`, the reconciler's real-Docker tests, the live drills) fail.

```bash
./tool_gateway/deadline/build.sh --check   # an x86_64 Linux host; offline, from the vendored source
```

The build uses the pinned Rust toolchain (`toolchain.sh` downloads exactly the tarballs listed in
`TOOLCHAIN.sha256` and checks each sha256 before unpacking), is reproducible, and `--check` compares the
result with the committed `tool_gateway/deadline/SHA256SUMS`; the sandbox compares it again before **every**
run. CI does the same in its own job (`deadline-helper`) and hands the binary to the test job as an artifact.
Where the file must live, and why, is in `tool_gateway/deadline/README.md`.

### The reconciler (D64)

`scripts/run_reconciler.py --mode dry-run|state-only [--once] [--interval 60]` finds what a crash or a lapse
left behind. There is no default mode. `dry-run` changes nothing and writes no audit record. `state-only`
moves stuck proposals to a terminal stage (each by one compare-and-set, each audited) and **does not kill,
remove or delete anything**: those are five switches, each **off by default** -- no environment variable,
configuration key or default turns one on, and nothing that ships starts the reconciler with one. A person turns
one on from the command line, for one run, by typing back a phrase at a terminal (`--enable kill`,
`--enable container`, `--enable proxy`; `network` and `file` are refused in this version). "Off" is a default,
not a state of the world: the drills (`scripts/drill_reconciler_*.py`) and the soak (`docs/D66_SOAK.md`) turn
the first three on -- the first drill only after a dry run had shown that every object in the plan was one it
had made, the others limited to their own engagements (`--engagement`) -- and nothing else has ever been run
with one. `--enable container` also needs `--evidence-dir DIR` -- a directory of yours, mode 0700 -- because a
container whose run ended in an unknown outcome is removed only after its `docker inspect` output and logs are
written there (in a 0700 subdirectory per engagement) and their SHA-256 are in the audit trail. Those files are
**raw data**, not redacted, as sensitive as the engagement; the service refuses to start if it cannot write one
there, and nothing prunes them. The thresholds come from the `RECONCILER_*` keys in
`.env.example`; with one missing it refuses to start. The reconciler needs the database at migration head
(`make db` creates its two roles and runs every migration) and its own login role `reconciler_reader`, which
can execute two read functions and nothing else. `docs/D64_RECONCILER_DESIGN.md` is the design;
`docs/D64_PREDELETION_COMPLETION.md` is what was built and measured, round by round.
`docs/D66_SOAK.md` is the method of the long run under faults (`scripts/soak/`), and `docs/D66_SOAK_PILOT_2026-10-15.md` what its pilots found.
