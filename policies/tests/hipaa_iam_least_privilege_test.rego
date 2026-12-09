# policies/tests/hipaa_iam_least_privilege_test.rego
package hipaa.iam_least_privilege_test

import rego.v1

import data.hipaa.iam_least_privilege

role_policy(policy_refs) := {
	"mode": "managed", "type": "aws_iam_role_policy", "name": "lambda_inline",
	"expressions": {"policy": {"references": policy_refs}},
}

doc(actions) := {
	"mode": "data", "type": "aws_iam_policy_document", "name": "lambda_least_privilege",
	"expressions": {"statement": [{"actions": {"constant_value": actions}}]},
}

doc_refs := ["data.aws_iam_policy_document.lambda_least_privilege.json", "data.aws_iam_policy_document.lambda_least_privilege"]

plan(resources) := {"configuration": {"root_module": {"resources": resources}}}

test_specific_actions_pass if {
	count(iam_least_privilege.deny) == 0 with input as plan([role_policy(doc_refs), doc(["dynamodb:PutItem", "s3:PutObject"])])
}

test_wildcard_fails if {
	count(iam_least_privilege.deny) == 1 with input as plan([role_policy(doc_refs), doc(["dynamodb:*"])])
}

# FAIL closed: the starter as delivered (jsonencode, not a policy document).
test_jsonencode_fails_closed if {
	count(iam_least_privilege.deny) == 1 with input as plan([role_policy(["aws_dynamodb_table.intake.arn", "aws_dynamodb_table.intake"])])
}