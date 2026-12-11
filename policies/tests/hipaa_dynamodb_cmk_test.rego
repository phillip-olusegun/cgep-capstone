# policies/tests/hipaa_dynamodb_cmk_test.rego
package hipaa.dynamodb_cmk_test

import rego.v1

import data.hipaa.dynamodb_cmk

table(sse) := {"configuration": {"root_module": {"resources": [{
	"mode": "managed", "type": "aws_dynamodb_table", "name": "intake", "expressions": sse,
}]}}}

# PASS: encrypted with Acme's key.
test_cmk_passes if {
	count(dynamodb_cmk.deny) == 0 with input as table({"server_side_encryption": [{
		"enabled": {"constant_value": true},
		"kms_key_arn": {"references": ["aws_kms_key.phi.arn", "aws_kms_key.phi"]},
	}]})
}

# FAIL: no encryption block (the starter as delivered, AWS-owned key).
test_default_key_fails if {
	count(dynamodb_cmk.deny) == 1 with input as table({})
}

# FAIL: enabled but no key named (AWS-managed KMS key, not Acme's).
test_aws_managed_key_fails if {
	count(dynamodb_cmk.deny) == 1 with input as table({"server_side_encryption": [{"enabled": {"constant_value": true}}]})
}