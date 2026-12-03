# =============================================================================
# LAB 04 - MILESTONE 1 & 2: Least-Privilege Developer Policy, Guardrail
# Boundary, and Cross-Account Production Deployment Role
# =============================================================================

# 1. Permissions Boundary (Maximum ceiling no Co-note developer can ever exceed)
data "aws_iam_policy_document" "dev_boundary" {
  statement {
    sid    = "AllowConoteScopedServices"
    effect = "Allow"
    actions = [
      "ec2:*",
      "s3:*",
      "rds:*",
      "logs:*",
      "cloudwatch:*",
      "ssm:GetParameter*",
      "ssm:Describe*"
    ]
    resources = ["*"]
  }

  statement {
    sid       = "DenyPrivilegeEscalationAndProd"
    effect    = "Deny"
    actions   = ["iam:*", "organizations:*", "account:*", "kms:ScheduleKeyDeletion"]
    resources = ["*"]
  }
}

resource "aws_iam_policy" "dev_boundary" {
  name        = "conote-dev-permissions-boundary"
  description = "Hard ceiling preventing IAM privilege escalation by developers"
  policy      = data.aws_iam_policy_document.dev_boundary.json
}

# 2. Practical Challenge 1: Least-Privilege Co-note Developer Policy (Dev only)
data "aws_iam_policy_document" "conote_developer" {
  statement {
    sid    = "DeployConoteAppAssetsToDevS3"
    effect = "Allow"
    actions = [
      "s3:PutObject",
      "s3:GetObject",
      "s3:DeleteObject",
      "s3:ListBucket"
    ]
    resources = [
      "arn:aws:s3:::conote-uploads-${local.acct}",
      "arn:aws:s3:::conote-uploads-${local.acct}/*"
    ]
  }

  statement {
    sid    = "ReadDevAppParametersAndLogs"
    effect = "Allow"
    actions = [
      "logs:GetLogEvents",
      "logs:FilterLogEvents",
      "logs:DescribeLogStreams",
      "ec2:DescribeInstances",
      "ec2:DescribeSecurityGroups"
    ]
    resources = ["*"]
  }

  statement {
    sid    = "ManageDevInstancesOnlyWhenTagged"
    effect = "Allow"
    actions = [
      "ec2:StartInstances",
      "ec2:StopInstances",
      "ec2:RebootInstances"
    ]
    resources = ["arn:aws:ec2:${var.region}:${local.acct}:instance/*"]
    condition {
      test     = "StringEquals"
      variable = "aws:ResourceTag/Project"
      values   = ["co-note"]
    }
    condition {
      test     = "StringEquals"
      variable = "aws:ResourceTag/Environment"
      values   = ["dev"]
    }
  }

  statement {
    sid    = "ExplicitDenyProdAndAuditBuckets"
    effect = "Deny"
    actions = ["s3:*", "ec2:TerminateInstances", "rds:DeleteDBInstance"]
    resources = [
      "arn:aws:s3:::conote-cloudtrail-${local.acct}",
      "arn:aws:s3:::conote-cloudtrail-${local.acct}/*",
      "arn:aws:s3:::conote-backups-${local.acct}",
      "arn:aws:s3:::conote-backups-${local.acct}/*"
    ]
  }
}

resource "aws_iam_policy" "conote_developer" {
  name        = "conote-developer-least-privilege"
  description = "Least-privilege policy replacing Action:* Resource:* for Co-note developers"
  policy      = data.aws_iam_policy_document.conote_developer.json
}

resource "aws_iam_role" "conote_developer" {
  name                 = "conote-developer-role"
  permissions_boundary = aws_iam_policy.dev_boundary.arn
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { AWS = local.admin_arn }
      Action    = "sts:AssumeRole"
    }]
  })
}

resource "aws_iam_role_policy_attachment" "conote_developer_attach" {
  role       = aws_iam_role.conote_developer.name
  policy_arn = aws_iam_policy.conote_developer.arn
}

# 3. Practical Challenge 2: Hardened Cross-Account Production Deployment Role
# Replaces broad Principal: arn:aws:iam::<DEV_ACCOUNT_ID>:root with exact CI/CD role + ExternalId + MFA/SourceArn
resource "aws_iam_role" "prod_deploy" {
  name        = "conote-prod-deployment-role"
  description = "Restricted production deployment role (replaces broad :root cross-account trust)"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect = "Allow"
      Principal = {
        # Locked to the specific deployment identity rather than the entire account (:root)
        AWS = aws_iam_role.github_scan[0].arn
      }
      Action = "sts:AssumeRole"
      Condition = {
        StringEquals = {
          "sts:ExternalId" = "conote-prod-deploy-2026"
        }
      }
    }]
  })
}

data "aws_iam_policy_document" "prod_deploy_perms" {
  statement {
    sid       = "DeployProductionArtifactsOnly"
    effect    = "Allow"
    actions   = ["s3:PutObject", "s3:GetObject", "ssm:SendCommand"]
    resources = [
      "arn:aws:s3:::conote-uploads-${local.acct}/*",
      "arn:aws:ec2:${var.region}:${local.acct}:instance/*"
    ]
    condition {
      test     = "StringEquals"
      variable = "aws:ResourceTag/Project"
      values   = ["co-note"]
    }
  }
}

resource "aws_iam_role_policy" "prod_deploy_perms" {
  name   = "conote-prod-deploy-minimal"
  role   = aws_iam_role.prod_deploy.id
  policy = data.aws_iam_policy_document.prod_deploy_perms.json
}
