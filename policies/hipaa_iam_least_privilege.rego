# policies/hipaa_iam_least_privilege.rego
# METADATA
# title: GAP-07 - Least-privilege inline IAM policies
# description: Inline role policies must be written as aws_iam_policy_document (so actions are reviewable at plan time) and must not Allow wildcard actions.
# custom:
#   framework: hipaa
#   controls:
#     - "164.312(a)(1)"
#   gap: GAP-07
#   severity: high
#   remediation: Write the policy as an aws_iam_policy_document listing only the specific actions the workload calls (e.g. dynamodb:PutItem, s3:PutObject).
package hipaa.iam_least_privilege

import rego.v1

resources := input.configuration.root_module.resources

role_policies contains p if {
	some p in resources
	p.mode == "managed"
	p.type == "aws_iam_role_policy"
}

# Fail closed: a policy the gate cannot read is treated as non-compliant.
deny contains msg if {
	some p in role_policies
	not doc_name(p)
	msg := sprintf("[HIPAA 164.312(a)(1)] GAP-07 aws_iam_role_policy.%s is not written as an aws_iam_policy_document, so its actions cannot be verified at plan time. Remediation: rewrite it as a policy document listing specific actions.", [p.name])
}

# Block wildcard actions in Allow statements.
deny contains msg if {
	some p in role_policies
	name := doc_name(p)
	some d in resources
	d.mode == "data"
	d.type == "aws_iam_policy_document"
	d.name == name
	some s in d.expressions.statement
	is_allow(s)
	some a in s.actions.constant_value
	contains(a, "*")
	msg := sprintf("[HIPAA 164.312(a)(1)] GAP-07 aws_iam_role_policy.%s allows wildcard action %q. Remediation: list only the specific actions the workload calls.", [p.name, a])
}

doc_name(p) := split(ref, ".")[2] if {
	some ref in p.expressions.policy.references
	startswith(ref, "data.aws_iam_policy_document.")
}

is_allow(s) if not s.effect
is_allow(s) if s.effect.constant_value == "Allow"