# policies/tests/hipaa_s3_tls_only_test.rego
package hipaa.s3_tls_only_test

import rego.v1

import data.hipaa.s3_tls_only

bucket := {"mode": "managed", "type": "aws_s3_bucket", "name": "uploads", "expressions": {}}

bucket_policy := {
	"mode": "managed", "type": "aws_s3_bucket_policy", "name": "uploads",
	"expressions": {
		"bucket": {"references": ["aws_s3_bucket.uploads.id", "aws_s3_bucket.uploads"]},
		"policy": {"references": ["data.aws_iam_policy_document.uploads_tls.json", "data.aws_iam_policy_document.uploads_tls"]},
	},
}

doc(effect, variable) := {
	"mode": "data", "type": "aws_iam_policy_document", "name": "uploads_tls",
	"expressions": {"statement": [{
		"effect": {"constant_value": effect},
		"condition": [{
			"test": {"constant_value": "Bool"},
			"variable": {"constant_value": variable},
			"values": {"constant_value": ["false"]},
		}],
	}]},
}

plan(resources) := {"configuration": {"root_module": {"resources": resources}}}

test_tls_deny_passes if {
	count(s3_tls_only.deny) == 0 with input as plan([bucket, bucket_policy, doc("Deny", "aws:SecureTransport")])
}

# FAIL: the starter as delivered (no bucket policy).
test_no_policy_fails if {
	count(s3_tls_only.deny) == 1 with input as plan([bucket])
}

# FAIL: a bucket policy that denies something else, not non-TLS.
test_wrong_condition_fails if {
	count(s3_tls_only.deny) == 1 with input as plan([bucket, bucket_policy, doc("Deny", "aws:SourceIp")])
}

# FAIL: an Allow statement is not a TLS guarantee.
test_allow_not_deny_fails if {
	count(s3_tls_only.deny) == 1 with input as plan([bucket, bucket_policy, doc("Allow", "aws:SecureTransport")])
}