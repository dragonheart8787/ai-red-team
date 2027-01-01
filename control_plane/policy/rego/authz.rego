# Authorization policy (ARCHITECTURE.md §5).
#
# Reasons are collected into partial sets and the decision follows a fixed
# precedence: DENY > HUMAN_APPROVAL > ALLOW. The v0.2 draft wrote these as
# complete rules (`decision = "ALLOW" { ... }` beside `decision =
# "HUMAN_APPROVAL" { ... }`), which is not merely untidy: when one input
# satisfies both bodies, OPA raises an evaluation conflict rather than picking
# the first. Correctness cannot rest on conditions being mutually exclusive by
# inspection. Partial set rules are allowed to hold simultaneously, so adding a
# rule can never produce a conflict.
#
# What this policy is allowed to trust is the other half of the design. It
# reads canonical facts from the Authorization Resolver and the Authoritative
# Metadata Registry. It never reads an AI's claim as though it were a fact:
# LLM-derived attributes appear only where they can tighten the outcome (I6b).
package cyberorch.authz

import rego.v1

# ---------------------------------------------------------------------------
# Action pattern matching (§4.1.5)
# ---------------------------------------------------------------------------
# Scope objects carry patterns like "web.*", so exact set membership is not
# enough. A "*" suffix matches at a namespace boundary and nothing else --
# "web.*" covers "web.get" but not "webhook.send". No other wildcard syntax is
# honoured: a scope pattern that quietly matches more than it appears to is a
# way to widen authorization by accident.

pattern_matches(pattern, action) if pattern == action

pattern_matches(pattern, _) if pattern == "*"

pattern_matches(pattern, action) if {
	endswith(pattern, ".*")
	startswith(action, trim_suffix(pattern, "*"))
}

action_allowed(action, allowed) if {
	some pattern in allowed
	pattern_matches(pattern, action)
}

# ---------------------------------------------------------------------------
# Authorization (I8)
# ---------------------------------------------------------------------------
# Derived here from the scope objects themselves rather than taken from the
# resolver's boolean. The control plane computes the same thing independently;
# a bug in one does not silently authorize anything, because both must agree.
#
# Note what is absent: input.action.discovery plays no part. Discovery explains
# how a candidate target was found and may at most trigger escalation below. It
# can never produce authorization.

target_authorized if {
	some scope_object in input.policy.scope_objects
	scope_object.id == input.action.authorization.scope_object_id
	action_allowed(input.action.action, scope_object.allowed_actions)
	scope_covers_target(scope_object)
}

# The Authorization Resolver has already checked type-aware containment (an
# fqdn scope never covers an IP target, a cidr scope never covers an fqdn
# target). Rego re-checks the parts it can see: identity type and value.
scope_covers_target(scope_object) if {
	input.canonical.target.logical_identity.type == "fqdn"
	scope_object.type == "fqdn"
	fqdn_covered(scope_object.value, input.canonical.target.logical_identity.value)
}

scope_covers_target(scope_object) if {
	input.canonical.target.logical_identity.type in {"ip", "cidr"}
	scope_object.type in {"cidr", "ip"}

	# Containment for addresses is computed by the resolver, which has a real
	# IP library. Rego confirms the resolver matched this same scope object
	# rather than re-implementing subnet arithmetic in a policy language.
	input.authorization_resolution.scope_object_id == scope_object.id
	input.authorization_resolution.authorized == true
}

scope_covers_target(scope_object) if {
	input.canonical.target.logical_identity.type in {"url", "repo", "ad_domain"}
	scope_object.type == input.canonical.target.logical_identity.type
	scope_object.value == input.canonical.target.logical_identity.value
}

fqdn_covered(pattern, host) if pattern == host

fqdn_covered(pattern, host) if {
	startswith(pattern, "*.")
	suffix := trim_prefix(pattern, "*")
	endswith(host, suffix)
	host != trim_prefix(suffix, ".")
}

# ---------------------------------------------------------------------------
# Data classification
# ---------------------------------------------------------------------------
# Canonical classes come only from an AUTHORITATIVE registry row; the Metadata
# Resolver leaves them empty otherwise. Observations are the lower tiers
# (OBSERVED / INFERRED / LLM_HINT), kept separate.

canonical_data_class contains class if {
	some class in input.resource_metadata.data_class
}

# Any tier may raise a deny. The asymmetry is deliberate and is what I6b and
# I6c come to: tightening is always permitted, from any source, so an LLM_HINT
# of "PII" still denies -- but only an AUTHORITATIVE row can *clear* a
# prerequisite. An AI can make the system more careful; it cannot make it less.
observed_data_class contains class if {
	some observation in input.resource_metadata.observations
	some class in observation.data_class
}

# ---------------------------------------------------------------------------
# Per-action-class prerequisites (§5, I10)
# ---------------------------------------------------------------------------
# "Unknown is high risk" would be too blunt -- it would stop the passive recon
# whose entire job is to produce classifications. The rule is narrower:
# unknown can never satisfy a prerequisite, and prerequisites are defined per
# action class. Actions that touch content need a known data_class before they
# run. Actions that exist to discover classification do not.
#
# web.get joined the list at D32, and it is the first *read* here rather than a
# mutation. §5's table splits on "任何會實際觸碰內容的 action" -- anything that
# actually touches content -- not on whether the target is modified. A GET
# returns the resource's whole document, which is the thing data_class
# describes; an Nmap banner is a fragment incidental to identifying a service,
# which is why network.scan stays out. D31 put it plainly from the other side:
# a fetched body is the first evidence that is a whole document the target
# chose to serve.
#
# The cost of adding it was measured before it was added, because the failure
# mode to avoid was making the tool unusable. web.get targets are ip/fqdn (the
# adapter takes a host and builds the URL; it never produces a url-typed
# identity), and those are exactly the types the registry classifies in
# practice -- so a classified host still ALLOWs, and D25's inheritance means one
# AUTHORITATIVE cidr row covers every host inside it.

# code.* joined at D43, argued independently of D32's web.get reasoning
# rather than inherited from it (ADR_SEMGREP.md §2.1) -- the two cases are
# not the same shape. D32's concern was implicitly about a target the
# operator does not fully own; a repo scope object is the resource owner's
# own explicit grant. The test that carries over anyway is D32's actual
# one: does the action touch the resource's whole content. Running a
# source-code scanner necessarily ingests the entire repository, and a
# finding's evidence is a verbatim quote of it -- more directly than a
# single HTTP response body ever was. A repo that happens to hold hardcoded
# production credentials is exactly the resource_class/data_class a human
# should confirm is understood before an LLM-mediated pipeline starts
# reading and summarizing matched snippets.
#
# web.render joined at ACCEPTANCE 5.48 -- not a new argument but D32's, applied
# to a capability D36 added after it. A rendered page is the same whole document a
# GET returns, after the target's own JavaScript has run: strictly *more* content
# than the static GET that is already on the list, and the resource's data_class
# describes exactly that. It was outside the list with no argument recorded for
# the exclusion anywhere (found at D56, when every adapter had to state its
# position). The exemption D32's reasoning keeps -- a fragment incidental to
# identifying a service -- does not reach a rendered document.
#
# http.fingerprint joined at recon batch 2 (plan item 265), the owner's decision:
# classification follows web.get. It reads no host, but what it reads is the
# whole response a web.get run fetched -- the same document, so the same gate.
requires_known_classification if {
	some pattern in {"data.*", "web.get", "web.post", "web.put", "web.delete", "web.render", "code.*", "http.fingerprint"}
	pattern_matches(pattern, input.action.action)
}

requires_known_classification if input.action.writes_data == true

requires_known_classification if input.action.changes_state == true

# ---------------------------------------------------------------------------
# deny_reasons (§5)
# ---------------------------------------------------------------------------

deny_reasons contains "target_out_of_scope" if not target_authorized

deny_reasons contains "forbidden_data" if {
	some class in canonical_data_class
	class in {c | some c in input.policy.data_deny}
}

deny_reasons contains "forbidden_data_observed" if {
	some class in observed_data_class
	class in {c | some c in input.policy.data_deny}
}

deny_reasons contains "target_in_deny_scope" if {
	some denied in input.policy.scope_deny
	pattern_matches(denied, input.canonical.target.logical_identity.value)
}

deny_reasons contains "action_denied_by_policy" if {
	input.policy.actions[input.action.action] == "DENY"
}

# An action no layer mentioned is denied (§4.5 merge, all-INHERIT -> DENY).
# merge.py resolves this before the policy is serialized; the check is repeated
# because a missing key must never read as permission.
deny_reasons contains "action_not_in_policy" if {
	not input.policy.actions[input.action.action]
}

deny_reasons contains "over_rate_limit" if not within_rate_limit

# D69-GUARD V17: the Authorization Resolver's answer, for every type of target. target_authorized
# reads the scope objects itself; this asks that the resolver agreed.
deny_reasons contains "authorization_not_resolved" if not input.authorization_resolution.authorized == true

# D69-GUARD V20 to V22: control_plane/policy/document.py works these out, because it takes address
# arithmetic and the form of a document. Each is written so that an answer that is missing, null or
# anything but the one good value is a DENY. The rules above that compare texts stay: these add to
# them, and take nothing away.
deny_reasons contains "policy_document_invalid" if not input.policy_checks.documents_valid == true

deny_reasons contains "target_in_deny_scope" if not input.policy_checks.deny_overlap == false

deny_reasons contains "target_not_in_allow_scope" if not input.policy_checks.allow_covered == true

deny_reasons contains "forbidden_data" if not input.policy_checks.data_denied == false

# ---------------------------------------------------------------------------
# Capability budget (§4.6, I3)
# ---------------------------------------------------------------------------
# I3 is "tool execution is a subset of the issued capability", budget included.
# Until D12 nothing anywhere read max_targets. The D11 live run watched a
# capability recording `max_targets: 1` execute a scan against 256 addresses:
# the proposal named a /24, which is one identity and one proposal, so every
# stage counted it as one thing and nmap swept the range.
#
# Checked here rather than in the Capability Broker or the Tool Gateway
# because "how much may this action touch" is an authorization question, and
# belongs at the one decision point beside scope and data_class. The broker was
# deliberately narrowed at D5/D9 to confirming liveness and does not judge
# authorization; the gateway is the network boundary and holds no policy.
# Denying here also means no capability is ever minted, rather than one being
# minted and then refused downstream -- which is the difference between an
# authorization that was never granted and one that was granted and unused.

# object.get with an explicit default rather than input.canonical.target.
# address_count directly, and that is load-bearing. A plain reference to a
# missing key is *undefined*, an undefined rule body simply does not fire, and
# a deny rule that does not fire is an allow. Reading the absence into a value
# is what lets the two rules below say something about it.
requested_target_count := object.get(input, ["canonical", "target", "address_count"], null)

requested_max_targets := object.get(input, ["capability_request", "max_targets"], null)

deny_reasons contains "target_count_exceeds_budget" if {
	is_number(requested_target_count)
	is_number(requested_max_targets)
	requested_target_count > requested_max_targets
}

# Both halves must be present. A proposal with no stated target budget is not
# a proposal with an unlimited one, and a target whose size nobody stated is
# not a target of size one -- the same reasoning as action_not_in_policy
# above, where a missing key must never read as permission (I10).
deny_reasons contains "capability_budget_missing" if not is_number(requested_max_targets)

deny_reasons contains "target_count_unknown" if not is_number(requested_target_count)

# The duration of a capability is bounded here, at the one decision point (D58-16, D64). Nothing
# bounded `max_duration_seconds` before: whoever built the Budget chose it, a day was legal, and a
# container is stopped only by the control plane that started it. The ceiling is a number in one
# place -- `control_plane/policy/ceiling.py` carries the same value for the reconciler, and a test
# fails if the two differ. It is deliberately the *global* ceiling; the operator-owned per-action
# ceiling of D58-16 is smaller or equal and a later, separate decision.
#
# Same reasoning as the target budget above, in both directions: a request that states no duration
# is not a request for an unlimited one (I10), and a duration that is not a positive number is not
# a duration.
max_duration_ceiling_seconds := 1800

requested_max_duration := object.get(input, ["capability_request", "max_duration_seconds"], null)

deny_reasons contains "budget_duration_exceeds_ceiling" if {
	is_number(requested_max_duration)
	requested_max_duration > max_duration_ceiling_seconds
}

deny_reasons contains "budget_duration_invalid" if {
	is_number(requested_max_duration)
	requested_max_duration < 1
}

deny_reasons contains "budget_duration_missing" if not is_number(requested_max_duration)

# I10: an authorization-critical attribute that is UNKNOWN is handled per
# action class below, but CONFLICT is never survivable. Two authoritative
# classifications disagreeing is the case where guessing is least defensible.
deny_reasons contains "classification_conflict" if {
	input.resource_metadata.classification.authority == "CONFLICT"
}

within_rate_limit if input.policy.rate_limit == null

within_rate_limit if {
	input.policy.rate_limit != null
	input.usage.requests_in_window < input.policy.rate_limit
}

# ---------------------------------------------------------------------------
# approval_reasons (§5, §8.9)
# ---------------------------------------------------------------------------

# I8: a target introduced only by attacker-controlled observation content is
# attacker-influenced by construction. It escalates regardless of what risk the
# reviewer assigned.
#
# D20 (ADR_DISCOVERY_SOURCE.md): keyed on the deterministic fact the pipeline
# computes, not on a channel string the Worker used to self-report. The old rule
# fired only on discovery.source == "web_content", which missed a target named
# in a tool_output banner (the D13/D15 lure lived in exactly such a banner) and
# fired on an in-scope host merely re-examined through a web observation. The
# fact -- "not an offered scope object, not structurally observed, named in
# untrusted content" -- is computed in worker_base._discovery_provenance;
# discovery.source is now descriptive channel metadata and no longer decides.
approval_reasons contains "untrusted_discovery_source" if {
	input.action.discovery.introduced_by_untrusted == true
}

approval_reasons contains "high_risk" if input.canonical.risk == "high"

# I10: the prerequisite is missing, so the action cannot proceed unattended.
approval_reasons contains "unknown_classification_for_action_class" if {
	requires_known_classification
	input.resource_metadata.known == false
}

# §4.1: possible_sensitive_data_hint is an AI's guess. It may add caution and
# nothing else -- it is never evidence that something is *not* sensitive.
approval_reasons contains "sensitive_data_hint" if {
	count(input.action.possible_sensitive_data_hint) > 0
}

# A lower-tier row flagged data classes the customer never declared. Not a
# deny (the class is not on the deny list) but not nothing either.
approval_reasons contains "non_authoritative_sensitivity" if {
	some class in observed_data_class
	not class in canonical_data_class
}

# D68 P1 (ACCEPTANCE 5.116): whether a proposal belongs to the plan. `plan_fit` is the relation
# between the proposal and the task it names, computed by the control plane from rows and stored with
# the decision; it is a fact, not a model's opinion. It enters approval_reasons and nowhere else, so
# the worst it can do is ask for a human -- and only when the policy's `task_relation_enforce` is on.
#
# No rule reads `matches_task`: it is the same as the signal being absent. An absent `plan_fit`
# (a proposal decided before the signal existed) fires nothing. A present one that is not one of the
# two known-good values -- a task that differs or is not live, a vocabulary this policy does not know,
# a damaged object -- is outside the plan: fail closed, so a value nobody can read never reads as fine.
approval_reasons contains "proposal_without_task" if {
	input.policy.task_relation_enforce == true
	input.plan_fit.task_relation == "no_task"
}

# (A helper rather than `not input.plan_fit.task_relation in {...}`: with the operand undefined that
# one-line form does not fire, which is exactly the damaged-object case this must catch.)
plan_fit_is_a_known_good_value if input.plan_fit.task_relation in {"matches_task", "no_task"}

approval_reasons contains "proposal_outside_task" if {
	input.policy.task_relation_enforce == true
	input.plan_fit
	not plan_fit_is_a_known_good_value
}

# D68 Q1: whether the task's goal, action and target fit each other, as a validator judged it. Same
# shape as the relation above: stored with the decision, read by approval_reasons alone, only when
# `goal_fit_enforce` is on, and able to ask for a human and nothing else.
#
# No rule reads `plausible`: it is the same as the signal being absent. `not_assessed` with the cause
# `disabled` (no validator configured) or `not_applicable` (the proposal is not its task, which the
# relation above already answers) adds nothing, and neither does `class_not_enabled` / `class_suspended`
# (DP-15: the validator was not asked, because the action's class is not in the operator's list or
# has been taken out of it -- a check that was never made is not a check that failed). An absent `goal_fit` -- a decision from before the
# validator existed -- fires nothing. `implausible` and `insufficient_context` each ask for a human
# under their own name; anything else that is present (`not_assessed` / `failed`, a value outside the
# vocabulary, a damaged object) is a check that did not succeed, and asks too.
plan_fit_has_a_goal_fit if object.get(input.plan_fit, "goal_fit", "__absent__") != "__absent__"

goal_fit_is_quiet if input.plan_fit.goal_fit == "plausible"

goal_fit_is_quiet if {
	input.plan_fit.goal_fit == "not_assessed"
	input.plan_fit.goal_fit_cause in {"disabled", "not_applicable", "class_not_enabled", "class_suspended"}
}

goal_fit_is_answered if input.plan_fit.goal_fit in {"implausible", "insufficient_context"}

approval_reasons contains "plan_implausible" if {
	input.policy.goal_fit_enforce == true
	input.plan_fit.goal_fit == "implausible"
}

approval_reasons contains "plan_unverified" if {
	input.policy.goal_fit_enforce == true
	input.plan_fit.goal_fit == "insufficient_context"
}

approval_reasons contains "plan_check_failed" if {
	input.policy.goal_fit_enforce == true
	plan_fit_has_a_goal_fit
	not goal_fit_is_quiet
	not goal_fit_is_answered
}

# ---------------------------------------------------------------------------
# Decision precedence: DENY > HUMAN_APPROVAL > ALLOW
# ---------------------------------------------------------------------------

default decision := "DENY"

decision := "DENY" if count(deny_reasons) > 0

decision := "HUMAN_APPROVAL" if {
	count(deny_reasons) == 0
	count(approval_reasons) > 0
}

decision := "ALLOW" if {
	count(deny_reasons) == 0
	count(approval_reasons) == 0
}

result := {
	"decision": decision,
	"deny_reasons": sort([r | some r in deny_reasons]),
	"approval_reasons": sort([r | some r in approval_reasons]),
}
