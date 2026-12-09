# policies/tests/hipaa_s3_cmk_test.rego
package hipaa.s3_cmk_test

import rego.v1

import data.hipaa.s3_cmk

bucket(name) := {"mode": "managed", "type": "aws_s3_bucket", "name": name, "expressions": {}}

sse(name, algorithm, key_refs) := {
	"mode": "managed",
	"type": "aws_s3_bucket_server_side_encryption_configuration",
	"name": name,
	"expressions": {
		"bucket": {"references": [sprintf("aws_s3_bucket.%s.id", [name]), sprintf("aws_s3_bucket.%s", [name])]},
		"rule": [{"apply_server_side_encryption_by_default": [{
			"sse_algorithm": {"constant_value": algorithm},
			"kms_master_key_id": {"references": key_refs},
		}]}],
	},
}

plan(resources) := {"configuration": {"root_module": {"resources": resources}}}

# PASS: uploads bucket uses Acme's KMS key.
test_cmk_passes if {
	count(s3_cmk.deny) == 0 with input as plan([bucket("uploads"), sse("uploads", "aws:kms", ["aws_kms_key.phi.arn", "aws_kms_key.phi"])])
}

# FAIL: AWS-managed SSE-S3 (GAP-01 as shipped by AWS defaults).
test_sse_s3_fails if {
	count(s3_cmk.deny) == 1 with input as plan([bucket("uploads"), sse("uploads", "AES256", [])])
}

# FAIL: no encryption configuration at all (the starter as delivered).
test_missing_config_fails if {
	count(s3_cmk.deny) == 1 with input as plan([bucket("uploads")])
}

# PASS: the documented exception (CloudTrail bucket) is not flagged.
test_exempt_trail_passes if {
	count(s3_cmk.deny) == 0 with input as plan([bucket("trail")])
}