# bootstrap/oidc-roles.tf
# GitHub Actions login roles. Applied by a human, never by the pipeline,
# so the pipeline cannot grant itself more access.

data "aws_caller_identity" "me" {}

# The GitHub OIDC provider already exists in this account (one per account).
data "aws_iam_openid_connect_provider" "github" {
  url = "https://token.actions.githubusercontent.com"
}

locals {
  owner = "phillip-olusegun"
  repo  = "cgep-capstone"
  acct  = data.aws_caller_identity.me.account_id

  # Both subject formats: older repos, and newer repos (owner and repo IDs).
  pr_subjects   = ["repo:${local.owner}/${local.repo}:pull_request", "repo:${local.owner}@*/${local.repo}@*:pull_request"]
  main_subjects = ["repo:${local.owner}/${local.repo}:ref:refs/heads/main", "repo:${local.owner}@*/${local.repo}@*:ref:refs/heads/main"]
}

data "aws_iam_policy_document" "trust_pr" {
  statement {
    actions = ["sts:AssumeRoleWithWebIdentity"]
    principals {
      type        = "Federated"
      identifiers = [data.aws_iam_openid_connect_provider.github.arn]
    }
    condition {
      test     = "StringEquals"
      variable = "token.actions.githubusercontent.com:aud"
      values   = ["sts.amazonaws.com"]
    }
    condition {
      test     = "StringLike"
      variable = "token.actions.githubusercontent.com:sub"
      values   = local.pr_subjects
    }
  }
}

data "aws_iam_policy_document" "trust_main" {
  statement {
    actions = ["sts:AssumeRoleWithWebIdentity"]
    principals {
      type        = "Federated"
      identifiers = [data.aws_iam_openid_connect_provider.github.arn]
    }
    condition {
      test     = "StringEquals"
      variable = "token.actions.githubusercontent.com:aud"
      values   = ["sts.amazonaws.com"]
    }
    condition {
      test     = "StringLike"
      variable = "token.actions.githubusercontent.com:sub"
      values   = local.main_subjects
    }
  }
}

######################################################################
# Guardrail for BOTH roles: the pipeline manages infrastructure, never
# reads patient data. HIPAA 164.312(a)(1) access control.
######################################################################
data "aws_iam_policy_document" "deny_phi_read" {
  statement {
    sid       = "DenyReadingPHIRecords"
    effect    = "Deny"
    actions   = ["dynamodb:GetItem", "dynamodb:BatchGetItem", "dynamodb:Query", "dynamodb:Scan"]
    resources = ["arn:aws:dynamodb:*:${local.acct}:table/acme-health-intake-submissions-*"]
  }
  statement {
    sid       = "DenyReadingPHIFiles"
    effect    = "Deny"
    actions   = ["s3:GetObject", "s3:GetObjectVersion"]
    resources = ["arn:aws:s3:::acme-health-intake-uploads-*/*"]
  }
}

resource "aws_iam_policy" "deny_phi_read" {
  name   = "acme-health-gha-deny-phi-read"
  policy = data.aws_iam_policy_document.deny_phi_read.json
}

######################################################################
# PLAN role: pull requests only, read-only.
######################################################################
resource "aws_iam_role" "plan" {
  name               = "acme-health-gha-plan"
  assume_role_policy = data.aws_iam_policy_document.trust_pr.json
}

resource "aws_iam_role_policy_attachment" "plan_readonly" {
  role       = aws_iam_role.plan.name
  policy_arn = "arn:aws:iam::aws:policy/ReadOnlyAccess"
}

resource "aws_iam_role_policy_attachment" "plan_deny_phi" {
  role       = aws_iam_role.plan.name
  policy_arn = aws_iam_policy.deny_phi_read.arn
}

# Plan must take the state lock (writes a small .tflock file), nothing else.
resource "aws_iam_role_policy" "plan_state_lock" {
  name = "state-lock"
  role = aws_iam_role.plan.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = ["s3:PutObject", "s3:DeleteObject"]
      Resource = "${aws_s3_bucket.state.arn}/capstone/terraform.tfstate.tflock"
    }]
  })
}

######################################################################
# APPLY role: main branch only. Broad rights to manage the stack, with
# explicit guardrails it cannot cross.
######################################################################
resource "aws_iam_role" "apply" {
  name               = "acme-health-gha-apply"
  assume_role_policy = data.aws_iam_policy_document.trust_main.json
}

resource "aws_iam_role_policy_attachment" "apply_admin" {
  role       = aws_iam_role.apply.name
  policy_arn = "arn:aws:iam::aws:policy/AdministratorAccess"
}

resource "aws_iam_role_policy_attachment" "apply_deny_phi" {
  role       = aws_iam_role.apply.name
  policy_arn = aws_iam_policy.deny_phi_read.arn
}

data "aws_iam_policy_document" "apply_guardrails" {
  statement {
    sid       = "DenyChangingPipelineRoles"
    effect    = "Deny"
    actions   = ["iam:*"]
    resources = ["arn:aws:iam::${local.acct}:role/acme-health-gha-*", "arn:aws:iam::${local.acct}:policy/acme-health-gha-*"]
  }
  statement {
    sid       = "DenyEvidenceTampering"
    effect    = "Deny"
    actions   = ["s3:BypassGovernanceRetention", "s3:PutBucketObjectLockConfiguration", "s3:DeleteBucket"]
    resources = ["arn:aws:s3:::acme-health-evidence-*", "arn:aws:s3:::acme-health-evidence-*/*"]
  }
  statement {
    sid       = "DenyAuditTrailTampering"
    effect    = "Deny"
    actions   = ["cloudtrail:StopLogging", "cloudtrail:DeleteTrail"]
    resources = ["*"]
  }
  statement {
    sid       = "DenyKeyDestruction"
    effect    = "Deny"
    actions   = ["kms:ScheduleKeyDeletion", "kms:DisableKey"]
    resources = ["*"]
  }
}

resource "aws_iam_policy" "apply_guardrails" {
  name   = "acme-health-gha-apply-guardrails"
  policy = data.aws_iam_policy_document.apply_guardrails.json
}

resource "aws_iam_role_policy_attachment" "apply_guardrails" {
  role       = aws_iam_role.apply.name
  policy_arn = aws_iam_policy.apply_guardrails.arn
}

output "plan_role_arn" {
  value = aws_iam_role.plan.arn
}

output "apply_role_arn" {
  value = aws_iam_role.apply.arn
}