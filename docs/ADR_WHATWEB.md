# ADR: WHATWEB — http.fingerprint, a web.get response read offline (recon batch 2)

Status: **accepted (owner decisions of 2026-12-22, recon batch 2; plan items 262, 265, 266).**
Implemented in recon batch 2's commit B. Every decision below was made by the owner or the review
layer at stages 0b-0d and in the instruction for this batch, and is recorded in
docs/D69_IMPLEMENTATION_PLAN.md items 262 and 265; this document is their analysis in the
template's order, not a second place to decide them.

## 0. What the tool is, and what it is not

WhatWeb 0.6.4 (GPL-2.0), commit `d279d93042d034f3fd29d5a893d44ccc0595d3f8` of
github.com/urbanadventurer/WhatWeb, run on Ruby 3.2 (`ruby:3.2-slim`, pinned by digest) with two
gems, addressable 2.10.0 and public_suffix 7.1.0, pinned by sha256. The owner accepted the licence
on the condition that it runs only as a CLI in a container of its own and is not linked into the
project's code; distributing the image would need the licence to be confirmed again.

It is **not** a network tool here. whatweb sets `OpenSSL::SSL::VERIFY_NONE` on every HTTPS path
(lib/extend-http.rb:111-112, :166-169; lib/target.rb:306-310) and has no CA option, so it cannot
verify the egress proxy's leaf (D35): as a network tool it is deferred (plan item 262). What this
action runs is whatweb's file mode (lib/target.rb:233-263): it reads one HTTP response from a file.

## 1. Scope model

Two actions (the owner's option 乙). web.get fetches the response through the egress proxy,
unchanged. http.fingerprint's URL is the one web.get fetched, built by the same function from the
same target and constraints (`_http.request_target`; since plan item 273 the target is one address
or one name, and the port and path are constraints), and its one parameter is `source_evidence_id`, the evidence
of that web.get run. No new target type; the scope object that authorizes web.get's host
authorizes this action only if it lists it in `allowed_actions`.

## 2. Authorization and classification

`KNOWN_CLASSIFICATION = "required"`, following web.get (the owner's decision): what whatweb reads
is the whole response, the document data_class describes. authz.rego's
`requires_known_classification` names `http.fingerprint`, with two policy tests (unclassified:
human approval; classified, not sensitive: ALLOW). Not in the harness's `ALLOWED_ACTIONS`; the
scheduler does not dispatch it (`SUPPORTED_ACTIONS` unchanged); migration 0033 only adds it to the
`scheduler_proposals` view's list, as 0032 did for dns.resolve.

## 3. Evidence

Before anything is written or run, the control plane (`dispatch.fingerprint_source`) requires: the
evidence is in this engagement; it was produced by a web.get run (`capabilities.action`, and the
run's tool is curl); that run succeeded and was not truncated; its URL is this run's URL; the raw
artifact's bytes hash to the sha256 recorded when it was written. Then the preprocessing
(`whatweb.response_from_raw`): the raw artifact's stderr marker occurs exactly once; the proxy's
CONNECT reply is removed with R41's `strip_connect_reply`; what is left starts with
`^HTTP/1\.[01] \d{3} `; a raw artifact carrying `Server: cyberorch-egress-proxy/` (evidence from
before R41, plan item 263) or `X-Cyberorch-Refusal` (the proxy's own refusal) is refused. Any
failure refuses the run (`source_evidence_refused`) with the reason, never the response's text.

The view is a whitelist: `http_status`, and per plugin its name, `version`, `os` and `certainty`;
`target` is the URL of the source evidence. Never kept: `string`, `account`, `filepath`, `module`,
`model`, `firmware`, whatweb's `target` (the file's path) and `request_config`. At most 64 plugins,
8 values each, 64 characters each. whatweb exits 0 on a file it cannot read as a response, with
`http_status` null (measured): such a run, and any output that is not one JSON array of one entry
with an integer status, is FAILED (`whatweb_output_unparsable`), never an empty result. The result
is never an observed identity: the harness's Observation of this evidence has none.

The dedup fingerprint holds the source evidence's id and sha256 (`execution_context`) and
whatweb's version (`tool_version`). Provenance: a new relation `input_of`, EVIDENCE -> RUN, drawn
from the run's committed `execution_context.source_evidence_id` (only for whatweb's runs), so
`why()` of a fingerprint walks back through the web.get evidence it read.

## 4. The threat model

### The carrier

The response is the target's content and may be crafted. whatweb parses it with its plugins'
regular expressions. A plugin that misbehaves on it can at worst produce a wrong or missing
fingerprint, or exhaust the container's budget (the deadline helper and memory limits bound it).

### Egress

None. `no_network=True`: the container has only loopback. No proxy, no request budget spent. In
file mode whatweb does no DNS and its plugins make no requests at `-a 1`; the one path out, a
redirect, is closed twice (`--follow-redirect=never`, `--max-redirects 0`) and would have nowhere to
go.

### If the tool is fully compromised

It holds nothing: no credential, no CA, no network. Its root is read-only; it can read the one
response file, which the engagement already holds. What it prints is read through the whitelist
above and marked untrusted.

### Credentials

None are mounted or needed.

### Ruby's own configuration

Ruby has no `-I`. The command runs `/usr/local/bin/ruby --disable=rubyopt
/usr/share/whatweb/whatweb ...`: RUBYOPT is ignored; RUBYLIB and the gem paths come only from the
environment, and the sandbox gives the container none but the image's. whatweb puts `.` on its
load path (whatweb:35), so its working directory is an empty, root-owned directory on the
read-only root (`/var/empty/whatweb`), and the response is mounted elsewhere (`/work`).

## 5. Tool Gateway integration

`tool_gateway/adapters/whatweb.py`; `NEEDS_DISPATCH = "dispatch_fingerprint"`; image
`cyberorch/whatweb:local` from `tool_gateway/images/build_whatweb_image.sh` and
`whatweb.Dockerfile`: the source fetched by full commit id and checked (`git rev-parse HEAD`
equals the pin, and a sha256 of the sorted per-file sha256 list equals
`dfaffd75986a48b330b9c45e90646ca070d49888264cd65f341c5fad19393bc0`, recorded from two independent
clones), the gems checked against their sha256 before they enter the build context, and the image
built with `docker build --network none`, the gems installed with `gem install --local`. The argv
is fixed: `-a 1 --follow-redirect=never --max-redirects 0 --color=never --quiet --log-json=-
/work/response.http`. CI builds the image; K2b2 scans it.

## 6. Decisions

Recorded in plan items 262 (deferral, option 乙, acquisition (b)) and 265 (this batch's design).
The harness may offer it, off by default and only beside `web.get` (plan item 279): the harness
finds the source evidence (`harness/source_evidence.py`), and every check of
`dispatch.fingerprint_source` is asked again.

## 7. What this document does not do

It does not make whatweb a network tool, and it does not let a fingerprint propose a target.
