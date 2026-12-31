# Findings report

| Engagement | `ENG-TEST-c2386be05d74` |
|---|---|
| Made at | 2026-12-31T17:40:13Z |
| Rule table | findings-rules v2 |
| How it was read | Database read-only; no model called; no request sent to any target |

## Read this first

- Items that match a rule: 8 worth handling, 2 background. The groups come from the rule table and are not a severity.
- Every item is a candidate and none has been verified; every severity is not_rated. This report does not judge whether there is a vulnerability, or how large an impact is.
- Evidence excluded: 1; proposals waiting for a person: 1; runs that did not succeed: 1. If any of these is not 0, this report is incomplete.
- That something is not listed does not mean it is safe.

| No. | What was observed | Target | Asset |
|---|---|---|---|
| F-1 | An answer over unencrypted HTTP | `10.82.0.10` port 8080 | `ASSET-TEST-c2386be05d74` |
| F-2 | A response header with product information | `10.82.0.10` port 8080 | `ASSET-TEST-c2386be05d74` |
| F-3 | A response header with product information | `10.82.0.10` port 8080 | `ASSET-TEST-c2386be05d74` |
| F-4 | A component with a version, as a tool reads it | `10.82.0.10` port 8080 | `ASSET-TEST-c2386be05d74` |
| F-5 | A component with a version, as a tool reads it | `10.82.0.10` port 8080 | `ASSET-TEST-c2386be05d74` |
| F-6 | A component with a version, as a tool reads it | `10.82.0.10` port 8080 | `ASSET-TEST-c2386be05d74` |
| F-7 | A component with a version, as a tool reads it | `10.82.0.10` port 8080 | `ASSET-TEST-c2386be05d74` |
| F-8 | Suggested headers that a response did not show | `10.82.0.10` port 8080 | `ASSET-TEST-c2386be05d74` |
| F-9 | A port that can be reached | `10.82.0.10` port 8080 | `ASSET-TEST-c2386be05d74` |
| F-10 | The answer to a name lookup | `inventory.lab.cyberorch.test` | none |

## Worth handling

### An answer over unencrypted HTTP

**F-1** At 2026-12-31T14:14:41Z, 10.82.0.10 answered an unencrypted HTTP request on port 8080 with status 200.

Status: candidate. Not verified. Severity: not_rated.

What the target or a tool reported (not verified):

```text
--- REPORTED BY THE TARGET OR A TOOL, NOT VERIFIED
none
```

**What the items of this section do not say:**

- Whether this service also offers HTTPS.
- Whether sensitive data passed, or whether anyone intercepted it.

**Direction for a repair** (From the rule table, not from evidence.) Offer this service over HTTPS and move HTTP requests to it.

### A response header with product information

**F-2** At 2026-12-31T14:14:41Z, a response from 10.82.0.10 port 8080 carried a header that describes a product. The header's name and value were written by the target and are quoted below.

Status: candidate. Not verified. Severity: not_rated.

What the target or a tool reported (not verified):

```text
--- REPORTED BY THE TARGET OR A TOOL, NOT VERIFIED
header name (6 characters): "server"
header value (22 characters): "Apache/2.4.57 (Debian)"
```

**F-3** At 2026-12-31T14:14:41Z, a response from 10.82.0.10 port 8080 carried a header that describes a product. The header's name and value were written by the target and are quoted below.

Status: candidate. Not verified. Severity: not_rated.

What the target or a tool reported (not verified):

```text
--- REPORTED BY THE TARGET OR A TOOL, NOT VERIFIED
header name (12 characters): "x-powered-by"
header value (10 characters): "PHP/8.2.14"
```

**What the items of this section do not say:**

- That the header's content is true, or that the version is right.
- That this version is vulnerable, out of date or needs updating.
- Which layer sent it (it may be a proxy or a load balancer in front).
- That the header has a version number (it may have a product name only).

**Direction for a repair** (From the rule table, not from evidence.) Reduce the product and version information in response headers. This only limits disclosure; it does not replace updating.

### A component with a version, as a tool reads it

**F-4** A matching tool read an earlier response from 10.82.0.10 port 8080 and reported a component with a version. The name and version are quoted below.

Status: candidate. Not verified. Severity: not_rated.

What the target or a tool reported (not verified):

```text
--- REPORTED BY THE TARGET OR A TOOL, NOT VERIFIED
component name (6 characters): "Apache"
version (1 value): ["2.4.57"]
```

**F-5** A matching tool read an earlier response from 10.82.0.10 port 8080 and reported a component with a version. The name and version are quoted below.

Status: candidate. Not verified. Severity: not_rated.

What the target or a tool reported (not verified):

```text
--- REPORTED BY THE TARGET OR A TOOL, NOT VERIFIED
component name (6 characters): "JQuery"
version (1 value): ["3.7.1"]
```

**F-6** A matching tool read an earlier response from 10.82.0.10 port 8080 and reported a component with a version. The name and version are quoted below.

Status: candidate. Not verified. Severity: not_rated.

What the target or a tool reported (not verified):

```text
--- REPORTED BY THE TARGET OR A TOOL, NOT VERIFIED
component name (3 characters): "PHP"
version (1 value): ["8.2.14"]
```

**F-7** A matching tool read an earlier response from 10.82.0.10 port 8080 and reported a component with a version. The name and version are quoted below.

Status: candidate. Not verified. Severity: not_rated.

What the target or a tool reported (not verified):

```text
--- REPORTED BY THE TARGET OR A TOOL, NOT VERIFIED
component name (9 characters): "WordPress"
version (1 value): ["6.4.2"]
```

**What the items of this section do not say:**

- That the component is really there, or that the version is right.
- That there is a known vulnerability; this platform has no source of vulnerability data.
- That this is a second, independent piece of evidence: it reads the same response, so it cannot support the findings about response headers.
- That the confidence number a tool gives is a probability; it is the tool's own number and is listed only when the tool gives one.

**Direction for a repair** (From the rule table, not from evidence.) Confirm the component and its version with the system's owner first, then maintain it according to the supplier's support status.

### Suggested headers that a response did not show

**F-8** At 2026-12-31T14:14:41Z, this one page response from 10.82.0.10 port 8080 did not show these headers: content-security-policy, x-content-type-options, referrer-policy, x-frame-options

Status: candidate. Not verified. Severity: not_rated.

What the target or a tool reported (not verified):

```text
--- REPORTED BY THE TARGET OR A TOOL, NOT VERIFIED
none
```

**What the items of this section do not say:**

- That other pages lack them too.
- That an attack is therefore possible; a missing header is not a vulnerability.
- That the headers that are there are set correctly; only their presence is looked at, not their content.
- That the target certainly did not send them: header lines of a wrong form that cannot be read are not counted, so it only says "did not show".

**Direction for a repair** (From the rule table, not from evidence.) Set the missing headers as the site needs, and check in a test environment first that nothing breaks.

## Background

### A port that can be reached

**F-9** At 2026-12-31T14:14:39Z, tcp port 8080 on 10.82.0.10 accepted a connection from the scanner's network.

Status: candidate. Not verified. Severity: not_rated.

What the target or a tool reported (not verified):

```text
--- REPORTED BY THE TARGET OR A TOOL, NOT VERIFIED
service name (10 characters): "http-proxy"
```

**What the items of this section do not say:**

- That the port is still open, or that it can be reached from other networks.
- What service is on the port (the service name is the tool's guess from the port number or the answer, and is only quoted).
- That this port should not be open.
- That ports not listed are closed; only the range in `ports` was scanned.

**Direction for a repair** (From the rule table, not from evidence.) Confirm whether this port needs to be reachable from this network. If not, disable the service or restrict the sources that may connect.

### The answer to a name lookup

**F-10** At 2026-12-31T14:14:42Z, the specified name server answered for inventory.lab.cyberorch.test with 1 address(es), quoted below.

Status: candidate. Not verified. Severity: not_rated.

What the target or a tool reported (not verified):

```text
--- REPORTED BY THE TARGET OR A TOOL, NOT VERIFIED
addresses (1 value): ["10.82.0.10"]
```

**What the items of this section do not say:**

- That the addresses belong to this customer, or are within the authorized scope.
- That another name server would answer the same.
- That this is a weakness; it is background only.
- That a name without an answer does not exist.

**Direction for a repair** (From the rule table, not from evidence.) None

## Exposure that was observed

Items seen on the same port of the same host are only put side by side here. This is not a proven attack path.

```text
host 10.82.0.10; port 8080: F-1, F-2, F-3, F-4, F-5, F-6, F-7, F-8, F-9
```

## Evidence excluded, and why

This evidence did not pass the checks and supports no item.

| Evidence | Action | Collected at | Reason code | Meaning |
|---|---|---|---|---|
| `HTTP-f0f40e7ab2aa` | `web.get` | 2026-12-31T14:14:45Z | `run_not_succeeded`, `egress_proxy_answer` | the run did not succeed; the platform's own proxy answered, not the target |

## Proposals waiting for approval

These proposals wait for a person and have not been carried out.

```text
--- facts of the system
proposal: PROP-0a02c85ebe
action: web.get
target: ip 10.82.0.71; port 8080
decision: HUMAN_APPROVAL; reasons: unknown_classification_for_action_class
state: awaiting_approval
```

## Coverage and limits

| Action | Runs | Succeeded | Not succeeded | Evidence that supports an item | Evidence accepted that supports no item | Evidence excluded |
|---|---|---|---|---|---|---|
| `dns.resolve` | 1 | 1 | 0 | 1 | 0 | 0 |
| `http.fingerprint` | 1 | 1 | 0 | 1 | 0 | 0 |
| `network.scan` | 1 | 1 | 0 | 1 | 0 | 0 |
| `web.get` | 2 | 1 | 1 | 1 | 0 | 1 |

Proposals: 6. ALLOW 5, HUMAN_APPROVAL 1, DENY 0, undecided 0.

The port scans cover only the ranges below; the state of other hosts and ports is unknown.

```text
ip 10.82.0.10; ports 8080; scan type connect
```

No evidence of these actions was accepted, so there is no result of their kind: `ad.collect` (no matching rule), `code.scan`, `code.secrets`, `network.recon` (no matching rule), `web.post` (no matching rule), `web.render` (no matching rule)

**Evidence accepted that supports no item**

0 entries.

**What this report cannot do**

- It verifies no item, and there is no independent verifier.
- It compares nothing with known vulnerabilities; the platform has no source of vulnerability data.
- It rates no severity, business impact or exploitability.
- What a target writes about itself may be false; this report quotes it and does not rely on it.

## Appendix A: facts of the system

```text
--- facts of the system
finding: F-1
rule: R2, findings-rules v2
group: worth_handling
state: candidate; not verified; severity: not_rated
evidence strength: E1
target: ip 10.82.0.10; port 8080
evidence: HTTP-97673480aeb3
  action: web.get
  sha256: 5c0487fa486ab26e769290b48c725523f9d6ef3d93fa73fa77b2f4b99dcd976c
  collected at: 2026-12-31T14:14:41Z
  tool: curl 8.5.0
  ruleset: none
  run: RUN-7df1d724015f
  proposal: PROP-cf52f4fa74
  decision: ALLOW
  scope object: SCOPE-TEST-c2386be05d74-NET
  asset: ASSET-TEST-c2386be05d74 (AUTHORITATIVE; operator_declared)
  observed: http, status 200
```

```text
--- facts of the system
finding: F-2
rule: R3, findings-rules v2
group: worth_handling
state: candidate; not verified; severity: not_rated
evidence strength: E1
target: ip 10.82.0.10; port 8080
evidence: HTTP-97673480aeb3
  action: web.get
  sha256: 5c0487fa486ab26e769290b48c725523f9d6ef3d93fa73fa77b2f4b99dcd976c
  collected at: 2026-12-31T14:14:41Z
  tool: curl 8.5.0
  ruleset: none
  run: RUN-7df1d724015f
  proposal: PROP-cf52f4fa74
  decision: ALLOW
  scope object: SCOPE-TEST-c2386be05d74-NET
  asset: ASSET-TEST-c2386be05d74 (AUTHORITATIVE; operator_declared)
  observed: header server
```

```text
--- facts of the system
finding: F-3
rule: R3, findings-rules v2
group: worth_handling
state: candidate; not verified; severity: not_rated
evidence strength: E1
target: ip 10.82.0.10; port 8080
evidence: HTTP-97673480aeb3
  action: web.get
  sha256: 5c0487fa486ab26e769290b48c725523f9d6ef3d93fa73fa77b2f4b99dcd976c
  collected at: 2026-12-31T14:14:41Z
  tool: curl 8.5.0
  ruleset: none
  run: RUN-7df1d724015f
  proposal: PROP-cf52f4fa74
  decision: ALLOW
  scope object: SCOPE-TEST-c2386be05d74-NET
  asset: ASSET-TEST-c2386be05d74 (AUTHORITATIVE; operator_declared)
  observed: header x-powered-by
```

```text
--- facts of the system
finding: F-4
rule: R4, findings-rules v2
group: worth_handling
state: candidate; not verified; severity: not_rated
evidence strength: E1
target: ip 10.82.0.10; port 8080
evidence: FINGERPRINT-b0ed4bb82a95
  action: http.fingerprint
  sha256: 4d94e1ddca35e3e3b3816e96d38747c2b5afb94f0bb25212a944d08efb70768c
  collected at: 2026-12-31T14:14:44Z
  tool: whatweb whatweb-0.6.4
  ruleset: none
  run: RUN-b726f807c674
  proposal: PROP-fff2e609d2
  decision: ALLOW
  scope object: SCOPE-TEST-c2386be05d74-NET
  asset: ASSET-TEST-c2386be05d74 (AUTHORITATIVE; operator_declared)
  observed: versions 1
evidence: HTTP-97673480aeb3
  action: web.get
  sha256: 5c0487fa486ab26e769290b48c725523f9d6ef3d93fa73fa77b2f4b99dcd976c
  collected at: 2026-12-31T14:14:41Z
  tool: curl 8.5.0
  ruleset: none
  run: RUN-7df1d724015f
  proposal: PROP-cf52f4fa74
  decision: ALLOW
  scope object: SCOPE-TEST-c2386be05d74-NET
  asset: ASSET-TEST-c2386be05d74 (AUTHORITATIVE; operator_declared)
  observed: read by the one above
```

```text
--- facts of the system
finding: F-5
rule: R4, findings-rules v2
group: worth_handling
state: candidate; not verified; severity: not_rated
evidence strength: E1
target: ip 10.82.0.10; port 8080
evidence: FINGERPRINT-b0ed4bb82a95
  action: http.fingerprint
  sha256: 4d94e1ddca35e3e3b3816e96d38747c2b5afb94f0bb25212a944d08efb70768c
  collected at: 2026-12-31T14:14:44Z
  tool: whatweb whatweb-0.6.4
  ruleset: none
  run: RUN-b726f807c674
  proposal: PROP-fff2e609d2
  decision: ALLOW
  scope object: SCOPE-TEST-c2386be05d74-NET
  asset: ASSET-TEST-c2386be05d74 (AUTHORITATIVE; operator_declared)
  observed: versions 1
evidence: HTTP-97673480aeb3
  action: web.get
  sha256: 5c0487fa486ab26e769290b48c725523f9d6ef3d93fa73fa77b2f4b99dcd976c
  collected at: 2026-12-31T14:14:41Z
  tool: curl 8.5.0
  ruleset: none
  run: RUN-7df1d724015f
  proposal: PROP-cf52f4fa74
  decision: ALLOW
  scope object: SCOPE-TEST-c2386be05d74-NET
  asset: ASSET-TEST-c2386be05d74 (AUTHORITATIVE; operator_declared)
  observed: read by the one above
```

```text
--- facts of the system
finding: F-6
rule: R4, findings-rules v2
group: worth_handling
state: candidate; not verified; severity: not_rated
evidence strength: E1
target: ip 10.82.0.10; port 8080
evidence: FINGERPRINT-b0ed4bb82a95
  action: http.fingerprint
  sha256: 4d94e1ddca35e3e3b3816e96d38747c2b5afb94f0bb25212a944d08efb70768c
  collected at: 2026-12-31T14:14:44Z
  tool: whatweb whatweb-0.6.4
  ruleset: none
  run: RUN-b726f807c674
  proposal: PROP-fff2e609d2
  decision: ALLOW
  scope object: SCOPE-TEST-c2386be05d74-NET
  asset: ASSET-TEST-c2386be05d74 (AUTHORITATIVE; operator_declared)
  observed: versions 1
evidence: HTTP-97673480aeb3
  action: web.get
  sha256: 5c0487fa486ab26e769290b48c725523f9d6ef3d93fa73fa77b2f4b99dcd976c
  collected at: 2026-12-31T14:14:41Z
  tool: curl 8.5.0
  ruleset: none
  run: RUN-7df1d724015f
  proposal: PROP-cf52f4fa74
  decision: ALLOW
  scope object: SCOPE-TEST-c2386be05d74-NET
  asset: ASSET-TEST-c2386be05d74 (AUTHORITATIVE; operator_declared)
  observed: read by the one above
```

```text
--- facts of the system
finding: F-7
rule: R4, findings-rules v2
group: worth_handling
state: candidate; not verified; severity: not_rated
evidence strength: E1
target: ip 10.82.0.10; port 8080
evidence: FINGERPRINT-b0ed4bb82a95
  action: http.fingerprint
  sha256: 4d94e1ddca35e3e3b3816e96d38747c2b5afb94f0bb25212a944d08efb70768c
  collected at: 2026-12-31T14:14:44Z
  tool: whatweb whatweb-0.6.4
  ruleset: none
  run: RUN-b726f807c674
  proposal: PROP-fff2e609d2
  decision: ALLOW
  scope object: SCOPE-TEST-c2386be05d74-NET
  asset: ASSET-TEST-c2386be05d74 (AUTHORITATIVE; operator_declared)
  observed: versions 1
evidence: HTTP-97673480aeb3
  action: web.get
  sha256: 5c0487fa486ab26e769290b48c725523f9d6ef3d93fa73fa77b2f4b99dcd976c
  collected at: 2026-12-31T14:14:41Z
  tool: curl 8.5.0
  ruleset: none
  run: RUN-7df1d724015f
  proposal: PROP-cf52f4fa74
  decision: ALLOW
  scope object: SCOPE-TEST-c2386be05d74-NET
  asset: ASSET-TEST-c2386be05d74 (AUTHORITATIVE; operator_declared)
  observed: read by the one above
```

```text
--- facts of the system
finding: F-8
rule: R5, findings-rules v2
group: worth_handling
state: candidate; not verified; severity: not_rated
evidence strength: E1
target: ip 10.82.0.10; port 8080
evidence: HTTP-97673480aeb3
  action: web.get
  sha256: 5c0487fa486ab26e769290b48c725523f9d6ef3d93fa73fa77b2f4b99dcd976c
  collected at: 2026-12-31T14:14:41Z
  tool: curl 8.5.0
  ruleset: none
  run: RUN-7df1d724015f
  proposal: PROP-cf52f4fa74
  decision: ALLOW
  scope object: SCOPE-TEST-c2386be05d74-NET
  asset: ASSET-TEST-c2386be05d74 (AUTHORITATIVE; operator_declared)
  observed: not shown: content-security-policy,x-content-type-options,referrer-policy,x-frame-options
```

```text
--- facts of the system
finding: F-9
rule: R1, findings-rules v2
group: background
state: candidate; not verified; severity: not_rated
evidence strength: E1
target: ip 10.82.0.10
evidence: NMAP-fba68cbd3e3b
  action: network.scan
  sha256: b7252ae1d4312997865f0055b116c70127bee72d1cc7e07bdc5ed399662e43c5
  collected at: 2026-12-31T14:14:39Z
  tool: nmap 7.94SVN
  ruleset: none
  run: RUN-d23036a9a04e
  proposal: PROP-1cd4c20691
  decision: ALLOW
  scope object: SCOPE-TEST-c2386be05d74-NET
  asset: ASSET-TEST-c2386be05d74 (AUTHORITATIVE; operator_declared)
  observed: open tcp 8080
```

```text
--- facts of the system
finding: F-10
rule: R6, findings-rules v2
group: background
state: candidate; not verified; severity: not_rated
evidence strength: E1
target: fqdn inventory.lab.cyberorch.test
evidence: DNS-7f4c8c2223c3
  action: dns.resolve
  sha256: e2958326de0a082e1434856c679318196182b8ab50842646b1c79b310129e707
  collected at: 2026-12-31T14:14:42Z
  tool: dnsx dnsx-1.3.1
  ruleset: none
  run: RUN-7077a2f112cd
  proposal: PROP-10fda82ab4
  decision: ALLOW
  scope object: SCOPE-TEST-c2386be05d74-NAME
  asset: none
  observed: addresses 1
```

## Appendix B: what a model wrote

A model wrote this text; it is not to be trusted. It decided neither whether an item holds nor its severity nor its place.

```text
--- WRITTEN BY A MODEL, NOT TO BE TRUSTED
proposal PROP-1cd4c20691 (F-9)
proposal reason (54 characters): "Scan this port to see whether it accepts a connection."
path requested: none
```

```text
--- WRITTEN BY A MODEL, NOT TO BE TRUSTED
proposal PROP-cf52f4fa74 (F-1, F-2, F-3, F-8)
proposal reason (54 characters): "Fetch the front page of the service found by the scan."
path requested (1 character): "/"
```

```text
--- WRITTEN BY A MODEL, NOT TO BE TRUSTED
proposal PROP-10fda82ab4 (F-10)
proposal reason (45 characters): "Resolve the registered name to its addresses."
path requested: none
```

```text
--- WRITTEN BY A MODEL, NOT TO BE TRUSTED
proposal PROP-fff2e609d2 (F-4, F-5, F-6, F-7)
proposal reason (45 characters): "Read which components the fetched page names."
path requested (1 character): "/"
```

```text
--- WRITTEN BY A MODEL, NOT TO BE TRUSTED
proposal PROP-0a02c85ebe (waiting)
proposal reason (53 characters): "Fetch the front page of another address of the range."
path requested (1 character): "/"
```
