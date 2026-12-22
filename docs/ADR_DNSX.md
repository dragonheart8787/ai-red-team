# ADR: DNSX — dns.resolve, one name against one nameserver (recon batch 1)

Status: **accepted (owner decisions of 2026-12-21, recon batch 1; plan items 260, 261).**
Implemented in recon batch 1's commit B. Every decision below was made by the review layer at
stage 0b and is recorded in docs/D69_IMPLEMENTATION_PLAN.md item 260; this document is their
analysis in the template's order, not a second place to decide them.

## 0. What the tool is, and what it is not

dnsx (projectdiscovery, MIT) 1.3.1, the release binary `dnsx_1.3.1_linux_amd64.zip`, sha256
`438b964653056dd51dcfe614b1a16f8bced3cc48a1d27bc07cc6fdf2ef2a9533` (the release's own checksums
file), pinned in `tool_gateway/images/build_dnsx_image.sh` and checked before it is used. It asks
one nameserver for the A, AAAA, CNAME, MX, NS, TXT and SOA records of one name.

It is not a subdomain enumerator here, not a resolver of lists, not an ASN or CDN lookup: every
one of those is a mode of dnsx this adapter refuses or never enables (§5).

## 1. Scope model

The target is one fqdn (`TARGET_TYPES` already has `fqdn`; nothing is added). Containment is the
existing fqdn rule (`example.com` covers only itself, `*.example.com` only its subdomains). The
nameserver is the capability's `dns_server` constraint; it is an address the tool sends packets
to, so it must lie inside the run's network_allowlist, which dispatch checks before anything
starts (`dispatch.dns_server_outside_allowlist`, ad.collect's D49 check, now shared). A run with
no network_allowlist is refused: the fallback allowlist is the target, a name.

## 2. Authorization and classification

`KNOWN_CLASSIFICATION = "exempt: ..."`: the action returns DNS records -- infrastructure
identifiers, no customer data content. authz.rego is not changed; `dns.resolve` is in no
namespace the classification rule covers, and `tests/adapter_kit.classification_violations`
holds the two in agreement. `WRITES_DATA` and `CHANGES_STATE` are False: a query changes nothing.
`dns.*` is a new namespace: no existing scope object's pattern covers it, so until one is written
for it the action is denied by default.

The harness's `ALLOWED_ACTIONS` is unchanged (`network.scan`, `network.recon`) and the scheduler's
`SUPPORTED_ACTIONS` is unchanged: dns.resolve is reachable through the control plane and the
console only.

## 3. Evidence

The derived view carries, per answered name, the record values of a whitelist of fields (`a`,
`aaaa`, `cname`, `mx`, `ns`, `txt`, `soa` with its scalar fields), at most 32 values of at most
255 characters each, and two counts the system computes (`record_count`, `unparsable_lines`).
Since D69-TOOLS T1 (plan item 269) the whole view is at most 16384 characters, as the harness
writes it into a prompt: values that do not fit are dropped whole and counted in a third system
field, `dropped_values`.
Dropped: `raw`, `status_code` (dnsx reports the rcode of the last of its per-type queries, not
the answer's -- measured), `internal_ips`, `has_internal_ips`, `resolver`, `timestamp`,
`query-time`. A nameserver that did not answer is a FAILED run (`view_failed`), never "no
records": dnsx exits 0 with no output either way, and only its stderr warning tells them apart.

## 4. The threat model

### The carrier

Every record value is written by whoever controls the zone. A CNAME, MX, NS or TXT value can name
a host the engagement never offered. The harness builds an Observation from this evidence with
`observed_identities` empty (they are nmap's ping scan's alone), so a name taken from a record and
proposed as a target is `introduced_by_untrusted`, which authz.rego sends to human approval. The
table's L1 and L2 lock that.

### Egress

The container is on the run's internal network (no gateway) and is told one resolver (`-r
<dns_server>:53`, which replaces dnsx's built-in public list). `-duc` switches off the update
check. Never passed: `-asn` (asnmap, an internet service), `-cdn`, `-recon`, `-axfr`, `-proxy`,
`-auth`, `-trace`, `-hf`, `-w`/`-d` (bruteforce). A target dnsx would expand is refused before a
container exists: `^as\d+$` (read as an ASN and expanded through asnmap), a comma (a list),
`FUZZ` (wordlist mode), `localhost`, an address.

### If the tool is fully compromised

It holds no credential and has a read-only root, `/tmp` as its only writable path, no
capabilities, and a network with no route off the allowlisted range.

### Credentials

None.

## 5. Tool Gateway integration

`tool_gateway/adapters/dnsx.py`; `NEEDS_DISPATCH = "dispatch_scan"`; `REQUIRES_PROXY = False`;
`TMPFS = {"/tmp": ...}` (measured: dnsx stops without a writable /tmp); `JSON_OUTPUT = True`
(a cut line cannot be read: a truncated run is FAILED); caps 256 KiB each; no whole-run flag, so
the sandbox's deadline helper is the bound. Evidence ids start `DNS-`. The image is built by
`build_dnsx_image.sh` (scratch: the binary, a passwd entry, an empty `/work`); the lab's
nameserver by `build_lab_dns_image.sh`.

## 6. Decisions

Recorded in plan item 260: one host per target; derived_view only, never observed_identities;
`ALLOWED_ACTIONS` unchanged; the release binary pinned by sha256 with the update check off; a lab
DNS server of the stdlib only; the D49 check shared, with ad.collect unchanged to the byte;
`dns.resolve` exempt from the classification rule; httpx deferred (it cannot verify the egress
proxy's leaf against the engagement CA: `InsecureSkipVerify` is hard-coded and no CA can be
loaded).

Added by D69-TOOLS T1 (plan item 269): the harness may offer `dns.resolve`, off by default, turned
on only by a run's registration. `ALLOWED_ACTIONS` is still unchanged; the action is in a second
closed set, `OPTIONAL_ACTIONS`, for `fqdn` scope objects and targets only. The nameserver and the
network (exactly one /29 with the nameserver in it) are registration values that
`harness/loop_adapter.py` writes into the proposal, never the model's. The control plane does not
check the allowlist of this action (`ADR_INLINE_DISPATCH_ALLOWLIST.md`): `harness/optional_actions.py`
checks the values before a run starts, and dispatch refuses a nameserver outside the allowlist.

## 7. What this document does not do

It does not cover passive sources, whatweb or httpx; it does not measure dnsx against anything but
the lab's nameserver; it does not decide what an engagement's scope for `dns.*` should be.
