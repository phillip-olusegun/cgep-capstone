# policies/hipaa_lambda_in_vpc.rego
# METADATA
# title: GAP-05 - Lambda functions run inside the VPC
# description: Lambda functions that handle PHI must run in private subnets with a security group, not the default Lambda network.
# custom:
#   framework: hipaa
#   controls:
#     - "164.312(e)(1)"
#   gap: GAP-05
#   severity: high
#   remediation: Add vpc_config { subnet_ids = aws_subnet.private[*].id, security_group_ids = [aws_security_group.<name>.id] } to the function.
package hipaa.lambda_in_vpc

import rego.v1

functions contains r if {
	some r in input.configuration.root_module.resources
	r.mode == "managed"
	r.type == "aws_lambda_function"
}

deny contains msg if {
	some f in functions
	not in_vpc(f)
	msg := sprintf("[HIPAA 164.312(e)(1)] GAP-05 aws_lambda_function.%s does not run inside the VPC. Remediation: add vpc_config with private subnet_ids and security_group_ids.", [f.name])
}

in_vpc(f) if {
	some v in f.expressions.vpc_config
	count(v.subnet_ids.references) > 0
	count(v.security_group_ids.references) > 0
}