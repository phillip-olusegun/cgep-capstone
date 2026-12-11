# policies/hipaa_s3_versioning.rego
# METADATA
# title: GAP-04 - S3 versioning for PHI buckets
# description: Every S3 bucket holding PHI must have versioning enabled so overwritten or deleted data can be recovered.
# custom:
#   framework: hipaa
#   controls:
#     - "164.308(a)(7)(ii)(A)"
#   gap: GAP-04
#   severity: medium
#   remediation: Add aws_s3_bucket_versioning with versioning_configuration { status = "Enabled" } referencing the bucket.
package hipaa.s3_versioning

import rego.v1

# Documented exceptions: buckets that hold no PHI. Each needs a written reason.
exempt := {"aws_s3_bucket.trail": "CloudTrail logs, no PHI; integrity from log-file validation (see WRITEUP trade-offs)"}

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
	not versioned(b)
	msg := sprintf("[HIPAA 164.308(a)(7)(ii)(A)] GAP-04 %s has no versioning, so overwritten PHI cannot be recovered. Remediation: add aws_s3_bucket_versioning with status = \"Enabled\".", [b])
}

versioned(b) if {
	some r in resources
	r.type == "aws_s3_bucket_versioning"
	some ref in r.expressions.bucket.references
	ref in {b, sprintf("%s.id", [b]), sprintf("%s.bucket", [b])}
	some vc in r.expressions.versioning_configuration
	vc.status.constant_value == "Enabled"
}