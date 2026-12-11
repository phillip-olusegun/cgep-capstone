# policies/tests/hipaa_lambda_in_vpc_test.rego
package hipaa.lambda_in_vpc_test

import rego.v1

import data.hipaa.lambda_in_vpc

fn(expr) := {"configuration": {"root_module": {"resources": [{
	"mode": "managed", "type": "aws_lambda_function", "name": "intake", "expressions": expr,
}]}}}

test_in_vpc_passes if {
	count(lambda_in_vpc.deny) == 0 with input as fn({"vpc_config": [{
		"subnet_ids": {"references": ["aws_subnet.private"]},
		"security_group_ids": {"references": ["aws_security_group.lambda.id", "aws_security_group.lambda"]},
	}]})
}

test_no_vpc_fails if {
	count(lambda_in_vpc.deny) == 1 with input as fn({})
}

test_no_security_group_fails if {
	count(lambda_in_vpc.deny) == 1 with input as fn({"vpc_config": [{
		"subnet_ids": {"references": ["aws_subnet.private"]},
		"security_group_ids": {"constant_value": []},
	}]})
}