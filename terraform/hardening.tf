# terraform/hardening.tf
# New resources that close gaps from GAPS.md. Changes to the starter's own
# resources are in hardening_override.tf.

######################################################################
# S3 uploads bucket: GAP-01, GAP-03, GAP-04
######################################################################

# GAP-01: customer-managed key. HIPAA 164.312(a)(2)(iv)
resource "aws_s3_bucket_server_side_encryption_configuration" "uploads" {
  bucket = aws_s3_bucket.uploads.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm     = "aws:kms"
      kms_master_key_id = aws_kms_key.phi.arn
    }
    bucket_key_enabled = true
  }
}

# GAP-04: versioning, so overwritten PHI can be recovered. HIPAA 164.308(a)(7)(ii)(A)
resource "aws_s3_bucket_versioning" "uploads" {
  bucket = aws_s3_bucket.uploads.id
  versioning_configuration { status = "Enabled" }
}

# Defence in depth: explicit public access block (not left to AWS defaults).
resource "aws_s3_bucket_public_access_block" "uploads" {
  bucket                  = aws_s3_bucket.uploads.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

# GAP-03: refuse any request not using TLS. HIPAA 164.312(e)(1)
data "aws_iam_policy_document" "uploads_tls" {
  statement {
    sid       = "DenyNonTLS"
    effect    = "Deny"
    actions   = ["s3:*"]
    resources = [aws_s3_bucket.uploads.arn, "${aws_s3_bucket.uploads.arn}/*"]
    principals {
      type        = "*"
      identifiers = ["*"]
    }
    condition {
      test     = "Bool"
      variable = "aws:SecureTransport"
      values   = ["false"]
    }
  }
}

resource "aws_s3_bucket_policy" "uploads" {
  bucket     = aws_s3_bucket.uploads.id
  policy     = data.aws_iam_policy_document.uploads_tls.json
  depends_on = [aws_s3_bucket_public_access_block.uploads]
}

######################################################################
# GAP-05: private network path for the Lambda. HIPAA 164.312(e)(1)
######################################################################

# Gateway endpoints (free): private routes to S3 and DynamoDB, no internet.
resource "aws_vpc_endpoint" "s3" {
  vpc_id            = aws_vpc.main.id
  service_name      = "com.amazonaws.${var.aws_region}.s3"
  vpc_endpoint_type = "Gateway"
  route_table_ids   = [aws_vpc.main.main_route_table_id]
}

resource "aws_vpc_endpoint" "dynamodb" {
  vpc_id            = aws_vpc.main.id
  service_name      = "com.amazonaws.${var.aws_region}.dynamodb"
  vpc_endpoint_type = "Gateway"
  route_table_ids   = [aws_vpc.main.main_route_table_id]
}

# Lambda firewall: no inbound; outbound HTTPS to S3 and DynamoDB only.
resource "aws_security_group" "lambda" {
  name        = "${local.name_prefix}-lambda-${local.suffix}"
  description = "Intake Lambda: egress HTTPS to S3 and DynamoDB endpoints only"
  vpc_id      = aws_vpc.main.id

  egress {
    description     = "HTTPS to S3 and DynamoDB gateway endpoints"
    from_port       = 443
    to_port         = 443
    protocol        = "tcp"
    prefix_list_ids = [aws_vpc_endpoint.s3.prefix_list_id, aws_vpc_endpoint.dynamodb.prefix_list_id]
  }
}

# Lets Lambda create its network interfaces in the private subnets.
resource "aws_iam_role_policy_attachment" "lambda_vpc" {
  role       = aws_iam_role.lambda.name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AWSLambdaVPCAccessExecutionRole"
}

######################################################################
# GAP-06: failure queue and tracing. HIPAA 164.312(b); 164.308(a)(7)
######################################################################

resource "aws_sqs_queue" "intake_dlq" {
  name                      = "${local.name_prefix}-dlq-${local.suffix}"
  kms_master_key_id         = aws_kms_key.phi.arn
  message_retention_seconds = 1209600
}

resource "aws_iam_role_policy_attachment" "lambda_xray" {
  role       = aws_iam_role.lambda.name
  policy_arn = "arn:aws:iam::aws:policy/AWSXRayDaemonWriteAccess"
}

######################################################################
# GAP-08: encrypted log group for API access logs. HIPAA 164.312(b)
######################################################################

resource "aws_cloudwatch_log_group" "api_access" {
  name              = "/aws/apigateway/${local.name_prefix}-${local.suffix}"
  retention_in_days = 365
  kms_key_id        = aws_kms_key.phi.arn
}


######################################################################
# GAP-07: least-privilege Lambda policy, written as a policy document so
# the actions can be checked by the policy gate at plan time.
# HIPAA 164.312(a)(1)
######################################################################

data "aws_iam_policy_document" "lambda_least_privilege" {
  statement {
    sid       = "WriteSubmission"
    actions   = ["dynamodb:PutItem"]
    resources = [aws_dynamodb_table.intake.arn]
  }
  statement {
    sid       = "WriteAttachment"
    actions   = ["s3:PutObject"]
    resources = ["${aws_s3_bucket.uploads.arn}/*"]
  }
  statement {
    sid       = "UseAcmeKey"
    actions   = ["kms:GenerateDataKey", "kms:Decrypt"]
    resources = [aws_kms_key.phi.arn]
  }
  statement {
    sid       = "SendToDeadLetterQueue"
    actions   = ["sqs:SendMessage"]
    resources = [aws_sqs_queue.intake_dlq.arn]
  }
}