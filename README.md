# ai-red-team

[繁體中文版](README.zh-TW.md)

A policy-controlled platform for security testing with several AI roles. **The AI may only propose. Whether
anything runs is decided by a deterministic control plane.**

> **Laboratory use only.** It has been run against its own laboratory targets and nothing else, and it has open
> gaps. Read [Known gaps](#known-gaps) before you run it. Use it only on systems you are authorized to test.

## What

It is:
- A control plane: it checks a proposal against a register of authorized targets and a policy, then issues a
  short-lived permission for one action.
- Adapters that run tools such as nmap, Semgrep and Gitleaks in isolated containers.
- A record of each step, from proposal to evidence, and a report made from it.

It is not:
- A product for real engagements.
- An exploitation or command-and-control framework. It has neither.
- A judge of findings. The report lists candidates, not verified and not rated.

## Known gaps

The ones to know first. All of them are listed, with how each was found, in the [threat
model](docs/D69_GUARD_THREAT_MODEL.md).

1. **A kill switch does not stop a container that is already running.** It runs on to its own limit, about 30
   minutes at the most (V6).
2. **Most tool output is not redacted before a model sees it.** Only `code.scan` and `code.secrets` redact
   theirs (V11; found by reading, not tested).
3. **A name can lead to a forbidden address.** The policy compares names and does not look them up, so a host
   name that resolves to a denied or unregistered address is not stopped (V25; found by reading, not tested).
4. **A DENY published while a proposal is being decided does not stop that proposal** (V15).
5. **The policy's rate limit never counts up.** No program gives it the number of requests made (V3; found by
   reading, not tested).

## Why

A model can be wrong, be steered by the page it reads, or state something false with confidence. So its word
must not grant permission. Here a model's output is only data to be checked: it cannot create an authorization,
lower a data classification or approve itself. The reviewing model can add caution and has no field for "this is
safe".

## Who

| Who | Does | Cannot |
|---|---|---|
| Supervisor (AI) | plans tasks | run anything |
| Worker (AI) | turns a task into a proposal | approve, or call a tool |
| Reviewer (AI) | raises doubts about a proposal | clear a doubt or lower a classification |
| Operator (a person) | registers scope, writes the policy, starts runs | approve without a signature |
| Signer (a person) | reads what would run and signs it with an SSH key | — |

It is for people who study or build controls around AI agents. The project is led by its owner, who makes the
decisions; the code is written and reviewed with the help of AI.

## Where

- **Targets:** only laboratory targets made for this project.
- **Tools:** in containers without capabilities and with a read-only file system. Their network leads to the
  authorized range only, or goes through a proxy that checks each request, or is absent.
- **Services:** on one machine, with PostgreSQL, OPA (Open Policy Agent, the policy engine) and Docker.

## When

As of 2027-01-01:

| Done | In progress | Not done |
|---|---|---|
| the control plane, sandbox and evidence store | repairing the open gaps, one batch at a time | the gaps above and the others listed in the threat model |
| signed approvals, and running what was approved | | any run on a real engagement |
| seven laboratory trials with real models ("shadows") | | |
| the findings report, in Chinese and English | | |
| tests with a hostile planner | | |
| the first repairs: the form of policy documents, allow and deny lists, the refusal for a name ([V17, V20 to V22](docs/D69_GUARD_THREAT_MODEL.md#repaired)) | | |

What the trials showed, and what they did not, is in the [technical
overview](docs/TECHNICAL_OVERVIEW.zh-TW.md#影子實驗結果) (Chinese). They were small, in one laboratory, and do not
support a general claim.

## How

```mermaid
flowchart TD
    S[Supervisor: plans a task] --> W[Worker: makes a proposal]
    W --> C[Target in one canonical form]
    C --> G[Registries: authorized? which data class?]
    G --> R[Reviewer: may only add caution]
    R --> P{OPA policy}
    P -->|DENY| X[Closed, nothing runs]
    P -->|HUMAN_APPROVAL| H[A person signs the document]
    P -->|ALLOW| K[Short-lived capability]
    H --> K
    K --> T[Tool in an isolated container]
    T --> E[Evidence and audit record]
    E --> F[Findings report]
    E -.->|shortened, marked as untrusted data| S
```

You need Python 3.12, PostgreSQL 16, OPA 1.x, Docker, and `nmap` and `ncat` on the host.

```bash
make setup                                 # Python environment and dependencies
make db                                    # database, roles, migrations
make sandbox-image                         # the nmap image
./tool_gateway/deadline/build.sh --check   # the program that ends a container on time
make test-opa                              # the policy's own tests
python -m operator_console                 # with .venv active: simulated runs, no model
```

The console listens on this machine only and prints its address. `make test` runs the whole suite and takes more
than an hour. What comes out: [an example of the report](docs/D69_REPORT_DEMO/findings.en.md), made from
laboratory data with scripted roles and no model.

## More

- [Technical overview](docs/TECHNICAL_OVERVIEW.zh-TW.md) (Chinese): components, trust, results, gaps
- [Operator reference](docs/OPERATOR_REFERENCE.md): layout, database roles, sandbox, commands
- [Architecture](docs/ARCHITECTURE.md), [harness runbook](docs/D69_HARNESS_OPERATOR_RUNBOOK.md) and
  [adding a tool](docs/NEW_TOOL_ONBOARDING.md)

## License

No license has been chosen yet; the repository has no LICENSE file. The tools it runs have licenses of their
own, for example WhatWeb under GPL-2.0 ([record](docs/ADR_WHATWEB.md)).
