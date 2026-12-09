# policies/hipaa_s3_cmk.rego
# METADATA
# title: GAP-01 - S3 encryption with a customer-managed key
# description: Every S3 bucket holding PHI must use SSE-KMS with an Acme-owned KMS key, not AWS-managed SSE-S3.
# custom:
#   framework: hipaa
#   controls:
#     - "164.312(a)(2)(iv)"
#   gap: GAP-01
#   severity: high
#   remediation: Add aws_s3_bucket_server_side_encryption_configuration with sse_algorithm = "aws:kms" and kms_master_key_id = aws_kms_key.<name>.arn.
package hipaa.s3_cmk

import rego.v1

# Documented exceptions: buckets that hold no PHI. Each needs a written reason.
exempt := {"aws_s3_bucket.trail": "CloudTrail logs, no PHI; SSE-S3 accepted (see WRITEUP trade-offs)"}

resources := input.configuration.root_module.resources

buckets contains addr if {
	some r in resources
	r.mode == "managed"
	r.type == "aws_s3_bucket"
	addr := sprintf("aws_s3_bucket.%s", [r.name])
	not exempt[addr]
}

deny contains msg if {
	some b in buckets
	not cmk_encrypted(b)
	msg := sprintf("[HIPAA 164.312(a)(2)(iv)] GAP-01 %s is not encrypted with a customer-managed KMS key. Remediation: add aws_s3_bucket_server_side_encryption_configuration with sse_algorithm = \"aws:kms\" and kms_master_key_id = aws_kms_key.<name>.arn.", [b])
}

cmk_encrypted(b) if {
	some r in resources
	r.type == "aws_s3_bucket_server_side_encryption_configuration"
	refs_bucket(r, b)
	some rule in r.expressions.rule
	some d in rule.apply_server_side_encryption_by_default
	d.sse_algorithm.constant_value == "aws:kms"
	some k in d.kms_master_key_id.references
	startswith(k, "aws_kms_key.")
}

refs_bucket(r, b) if {
	some ref in r.expressions.bucket.references
	ref in {b, sprintf("%s.id", [b]), sprintf("%s.bucket", [b])}
}