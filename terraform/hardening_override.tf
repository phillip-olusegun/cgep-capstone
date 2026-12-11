# terraform/hardening_override.tf
# Terraform override file: patches the starter's resources in main.tf without
# editing main.tf. Each block below changes only the settings it lists.

# GAP-02: DynamoDB encrypted with Acme's CMK. HIPAA 164.312(a)(2)(iv)
# Plus point-in-time recovery (35-day restore window). HIPAA 164.308(a)(7)(ii)(A)
resource "aws_dynamodb_table" "intake" {
  server_side_encryption {
    enabled     = true
    kms_key_arn = aws_kms_key.phi.arn
  }
  point_in_time_recovery {
    enabled = true
  }
}

# GAP-07: least privilege. Only the actions handler.py actually calls.
# HIPAA 164.312(a)(1) access control
resource "aws_iam_role_policy" "lambda_inline" {
  policy = data.aws_iam_policy_document.lambda_least_privilege.json
}

# GAP-05: run inside the starter's private subnets.
# GAP-06: concurrency cap, dead-letter queue, active tracing.
resource "aws_lambda_function" "intake" {
  reserved_concurrent_executions = 10

  vpc_config {
    subnet_ids         = aws_subnet.private[*].id
    security_group_ids = [aws_security_group.lambda.id]
  }

  dead_letter_config {
    target_arn = aws_sqs_queue.intake_dlq.arn
  }

  tracing_config {
    mode = "Active"
  }
}

# GAP-08: access logging (no request bodies, so no PHI in logs) and throttling.
# HIPAA 164.312(b) audit controls
resource "aws_apigatewayv2_stage" "default" {
  access_log_settings {
    destination_arn = aws_cloudwatch_log_group.api_access.arn
    format = jsonencode({
      requestId      = "$context.requestId"
      sourceIp       = "$context.identity.sourceIp"
      requestTime    = "$context.requestTime"
      httpMethod     = "$context.httpMethod"
      routeKey       = "$context.routeKey"
      status         = "$context.status"
      responseLength = "$context.responseLength"
      errorMessage   = "$context.integrationErrorMessage"
    })
  }

  default_route_settings {
    throttling_burst_limit = 20
    throttling_rate_limit  = 10
  }
}