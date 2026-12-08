# terraform/kms.tf
# Acme Health customer-managed key (CMK) for PHI, logs and evidence.
# HIPAA 164.312(a)(2)(iv) encryption and decryption.

data "aws_caller_identity" "current_acct" {}

data "aws_iam_policy_document" "kms" {
  # Account administrators manage the key; IAM policies decide who may use it.
  statement {
    sid       = "EnableAccountAdministration"
    actions   = ["kms:*"]
    resources = ["*"]
    principals {
      type        = "AWS"
      identifiers = ["arn:aws:iam::${data.aws_caller_identity.current_acct.account_id}:root"]
    }
  }

  # CloudWatch Logs may encrypt this account's log groups (API access logs, GAP-08).
  statement {
    sid       = "AllowCloudWatchLogs"
    actions   = ["kms:Encrypt*", "kms:Decrypt*", "kms:ReEncrypt*", "kms:GenerateDataKey*", "kms:Describe*"]
    resources = ["*"]
    principals {
      type        = "Service"
      identifiers = ["logs.${var.aws_region}.amazonaws.com"]
    }
    condition {
      test     = "ArnLike"
      variable = "kms:EncryptionContext:aws:logs:arn"
      values   = ["arn:aws:logs:${var.aws_region}:${data.aws_caller_identity.current_acct.account_id}:log-group:*"]
    }
  }
}

resource "aws_kms_key" "phi" {
  description             = "Acme Health CMK for PHI (S3 uploads, DynamoDB, DLQ), logs and the evidence vault"
  enable_key_rotation     = true
  deletion_window_in_days = 30
  policy                  = data.aws_iam_policy_document.kms.json
}

resource "aws_kms_alias" "phi" {
  name          = "alias/acme-health-phi-${random_id.suffix.hex}"
  target_key_id = aws_kms_key.phi.key_id
}