# =====================================================================
# Lab 5 - Milestone 3: SIEM log sources and identities
#  - /conote/falco log group (Falco alerts via Falcosidekick)
#  - EKS Pod Identity so ONLY the falcosidekick pod can write there
#  - conote-siem-reader: read-only identity used by Filebeat on the laptop
# Existing sources reused (all CloudWatch Logs, KMS alias/conote-monitoring):
#   /conote/cloudtrail, /conote/vpc-flow-logs, /aws/eks/conote-eks/cluster,
#   aws-waf-logs-conote
# =====================================================================

data "aws_caller_identity" "m3" {}

locals {
  m3_account = data.aws_caller_identity.m3.account_id
  siem_log_groups = [
    "/conote/cloudtrail",
    "/conote/vpc-flow-logs",
    "/aws/eks/conote-eks/cluster",
    "aws-waf-logs-conote",
    "/conote/falco",
  ]
  siem_log_group_arns = [for g in local.siem_log_groups : "arn:aws:logs:eu-west-1:${local.m3_account}:log-group:${g}"]
}

# ---------- Falco alerts log group ----------
resource "aws_cloudwatch_log_group" "falco" {
  name              = "/conote/falco"
  retention_in_days = 365
  kms_key_id        = data.aws_kms_alias.monitoring.target_key_arn
}

# ---------- EKS Pod Identity for Falcosidekick ----------
resource "aws_eks_addon" "pod_identity" {
  cluster_name = "conote-eks"
  addon_name   = "eks-pod-identity-agent"
}

data "aws_iam_policy_document" "falcosidekick_trust" {
  statement {
    actions = ["sts:AssumeRole", "sts:TagSession"]
    principals {
      type        = "Service"
      identifiers = ["pods.eks.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "falcosidekick" {
  name               = "conote-falcosidekick"
  description        = "Falcosidekick may only write Falco alerts to /conote/falco"
  assume_role_policy = data.aws_iam_policy_document.falcosidekick_trust.json
}

data "aws_iam_policy_document" "falcosidekick" {
  statement {
    sid     = "WriteFalcoAlertsOnly"
    actions = ["logs:CreateLogStream", "logs:PutLogEvents", "logs:DescribeLogStreams"]
    resources = [
      "arn:aws:logs:eu-west-1:${local.m3_account}:log-group:/conote/falco",
      "arn:aws:logs:eu-west-1:${local.m3_account}:log-group:/conote/falco:*",
    ]
  }
}

resource "aws_iam_role_policy" "falcosidekick" {
  name   = "falco-alerts-to-cloudwatch"
  role   = aws_iam_role.falcosidekick.id
  policy = data.aws_iam_policy_document.falcosidekick.json
}

resource "aws_eks_pod_identity_association" "falcosidekick" {
  cluster_name    = "conote-eks"
  namespace       = "falco"
  service_account = "falco-falcosidekick"
  role_arn        = aws_iam_role.falcosidekick.arn
  depends_on      = [aws_eks_addon.pod_identity]
}

# ---------- Read-only SIEM ingestion identity ----------
resource "aws_iam_user" "siem_reader" {
  name = "conote-siem-reader"
  tags = { Purpose = "Read-only SIEM ingestion by Filebeat - Lab 5 M3" }
}

data "aws_iam_policy_document" "siem_reader" {
  statement {
    sid       = "ListLogGroups"
    actions   = ["logs:DescribeLogGroups"]
    resources = ["*"]
  }
  statement {
    sid       = "ReadCoNoteSecurityLogsOnly"
    actions   = ["logs:DescribeLogStreams", "logs:FilterLogEvents", "logs:GetLogEvents"]
    resources = concat(local.siem_log_group_arns, [for a in local.siem_log_group_arns : "${a}:*"])
  }
  # Guard rail: even if more permissions are attached later by mistake,
  # this identity can never do anything except read these logs.
  statement {
    sid    = "DenyEverythingElse"
    effect = "Deny"
    not_actions = [
      "logs:DescribeLogGroups", "logs:DescribeLogStreams",
      "logs:FilterLogEvents", "logs:GetLogEvents", "sts:GetCallerIdentity",
    ]
    resources = ["*"]
  }
}

resource "aws_iam_user_policy" "siem_reader" {
  name   = "siem-read-only"
  user   = aws_iam_user.siem_reader.name
  policy = data.aws_iam_policy_document.siem_reader.json
}

output "falco_log_group" { value = aws_cloudwatch_log_group.falco.name }
output "falcosidekick_role_arn" { value = aws_iam_role.falcosidekick.arn }
output "siem_reader_user" { value = aws_iam_user.siem_reader.name }

# Falcosidekick writes into this stream (it does not create streams itself)
resource "aws_cloudwatch_log_stream" "falco_alerts" {
  name           = "falco-alerts"
  log_group_name = aws_cloudwatch_log_group.falco.name
}
