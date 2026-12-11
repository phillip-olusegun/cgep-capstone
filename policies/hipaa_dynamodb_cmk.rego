# policies/hipaa_dynamodb_cmk.rego
# METADATA
# title: GAP-02 - DynamoDB encryption with a customer-managed key
# description: Every DynamoDB table holding PHI must be encrypted with an Acme-owned KMS key, not the AWS-owned default.
# custom:
#   framework: hipaa
#   controls:
#     - "164.312(a)(2)(iv)"
#   gap: GAP-02
#   severity: high
#   remediation: Add server_side_encryption { enabled = true, kms_key_arn = aws_kms_key.<name>.arn } to the table.
package hipaa.dynamodb_cmk

import rego.v1

tables contains r if {
	some r in input.configuration.root_module.resources
	r.mode == "managed"
	r.type == "aws_dynamodb_table"
}

deny contains msg if {
	some t in tables
	not cmk_encrypted(t)
	msg := sprintf("[HIPAA 164.312(a)(2)(iv)] GAP-02 aws_dynamodb_table.%s is not encrypted with a customer-managed KMS key. Remediation: add server_side_encryption { enabled = true, kms_key_arn = aws_kms_key.<name>.arn }.", [t.name])
}

cmk_encrypted(t) if {
	some s in t.expressions.server_side_encryption
	s.enabled.constant_value == true
	some k in s.kms_key_arn.references
	startswith(k, "aws_kms_key.")
}