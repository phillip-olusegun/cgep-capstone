# policies/tests/hipaa_s3_versioning_test.rego
package hipaa.s3_versioning_test

import rego.v1

import data.hipaa.s3_versioning

bucket(name) := {"mode": "managed", "type": "aws_s3_bucket", "name": name, "expressions": {}}

versioning(name, status) := {
	"mode": "managed", "type": "aws_s3_bucket_versioning", "name": name,
	"expressions": {
		"bucket": {"references": [sprintf("aws_s3_bucket.%s.id", [name]), sprintf("aws_s3_bucket.%s", [name])]},
		"versioning_configuration": [{"status": {"constant_value": status}}],
	},
}

plan(resources) := {"configuration": {"root_module": {"resources": resources}}}

test_enabled_passes if {
	count(s3_versioning.deny) == 0 with input as plan([bucket("uploads"), versioning("uploads", "Enabled")])
}

test_missing_fails if {
	count(s3_versioning.deny) == 1 with input as plan([bucket("uploads")])
}

test_suspended_fails if {
	count(s3_versioning.deny) == 1 with input as plan([bucket("uploads"), versioning("uploads", "Suspended")])
}

test_exempt_trail_passes if {
	count(s3_versioning.deny) == 0 with input as plan([bucket("trail")])
}