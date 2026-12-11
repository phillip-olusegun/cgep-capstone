# policies/hipaa_s3_tls_only.rego
# METADATA
# title: GAP-03 - S3 buckets refuse non-TLS requests
# description: Every S3 bucket must have a bucket policy, written as an aws_iam_policy_document, that denies requests where aws:SecureTransport is false.
# custom:
#   framework: hipaa
#   controls:
#     - "164.312(e)(1)"
#   gap: GAP-03
#   severity: high
#   remediation: Add aws_s3_bucket_policy using an aws_iam_policy_document with a Deny statement on condition aws:SecureTransport = false.
package hipaa.s3_tls_only

import rego.v1

resources := input.configuration.root_module.resources

buckets contains addr if {
	some r in resources
	r.mode == "managed"
	r.type == "aws_s3_bucket"
	addr := sprintf("aws_s3_bucket.%s", [r.name])
}

deny contains msg if {
	some b in buckets
	not tls_only(b)
	msg := sprintf("[HIPAA 164.312(e)(1)] GAP-03 %s does not deny non-TLS requests. Remediation: add aws_s3_bucket_policy from an aws_iam_policy_document with Deny on aws:SecureTransport = false.", [b])
}

tls_only(b) if {
	some p in resources
	p.mode == "managed"
	p.type == "aws_s3_bucket_policy"
	some bref in p.expressions.bucket.references
	bref in {b, sprintf("%s.id", [b]), sprintf("%s.bucket", [b])}
	some pref in p.expressions.policy.references
	startswith(pref, "data.aws_iam_policy_document.")
	doc_name := split(pref, ".")[2]
	some d in resources
	d.mode == "data"
	d.type == "aws_iam_policy_document"
	d.name == doc_name
	some s in d.expressions.statement
	s.effect.constant_value == "Deny"
	some c in s.condition
	c.variable.constant_value == "aws:SecureTransport"
	"false" in c.values.constant_value
}