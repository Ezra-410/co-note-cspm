# =====================================================================
# Lab 5 - Milestone 4: Event-Driven Serverless Remediation
#  - SQS Dead-Letter Queue for failed remediation invocations
#  - 4 least-privilege IAM roles (Falco bridge + Playbooks A, B, C)
#  - CloudWatch Logs subscription filter: /conote/falco -> falco_to_eb
#  - EventBridge rules -> Playbook A (SG), Playbook B (Pod), Playbook C (IAM)
#  - EKS Access Entry scoped strictly to namespace "conote" for Playbook B
# =====================================================================

data "aws_caller_identity" "m4" {}
locals { m4_acct = data.aws_caller_identity.m4.account_id }

# ---------- Dead-Letter Queue (retries + failure capture) ----------
resource "aws_sqs_queue" "remediation_dlq" {
  name                      = "conote-remediation-dlq"
  message_retention_seconds = 1209600
  kms_master_key_id         = data.aws_kms_alias.monitoring.target_key_arn
}

# ---------- Zip packages for the 4 Lambdas ----------
data "archive_file" "falco_bridge" {
  type        = "zip"
  source_file = "${path.module}/../../lab5/m4/falco_to_eb.py"
  output_path = "${path.module}/.build/falco_to_eb.zip"
}
data "archive_file" "playbook_a" {
  type        = "zip"
  source_file = "${path.module}/../../lab5/m4/playbook_a_sg.py"
  output_path = "${path.module}/.build/playbook_a_sg.zip"
}
data "archive_file" "playbook_b" {
  type        = "zip"
  source_file = "${path.module}/../../lab5/m4/playbook_b_pod.py"
  output_path = "${path.module}/.build/playbook_b_pod.zip"
}
data "archive_file" "playbook_c" {
  type        = "zip"
  source_file = "${path.module}/../../lab5/m4/playbook_c_iam.py"
  output_path = "${path.module}/.build/playbook_c_iam.zip"
}

data "aws_iam_policy_document" "lambda_assume" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["lambda.amazonaws.com"]
    }
  }
}

# ---------- 1. Falco CloudWatch Logs -> EventBridge Bridge ----------
resource "aws_iam_role" "falco_bridge" {
  name               = "conote-lambda-falco-bridge"
  assume_role_policy = data.aws_iam_policy_document.lambda_assume.json
}
resource "aws_iam_role_policy_attachment" "falco_bridge_logs" {
  role       = aws_iam_role.falco_bridge.name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
}
resource "aws_iam_role_policy" "falco_bridge" {
  name = "put-falco-events-only"
  role = aws_iam_role.falco_bridge.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Action    = ["events:PutEvents"]
      Resource  = "arn:aws:events:eu-west-1:${local.m4_acct}:event-bus/default"
      Condition = { StringEquals = { "events:source" = "conote.falco" } }
    }]
  })
}

resource "aws_lambda_function" "falco_bridge" {
  function_name    = "conote-falco-to-eventbridge"
  role             = aws_iam_role.falco_bridge.arn
  runtime          = "python3.12"
  handler          = "falco_to_eb.handler"
  filename         = data.archive_file.falco_bridge.output_path
  source_code_hash = data.archive_file.falco_bridge.output_base64sha256
  timeout          = 15
}

resource "aws_lambda_permission" "cw_to_falco_bridge" {
  statement_id  = "AllowCloudWatchLogsInvoke"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.falco_bridge.function_name
  principal     = "logs.eu-west-1.amazonaws.com"
  source_arn    = "${aws_cloudwatch_log_group.falco.arn}:*"
}

resource "aws_cloudwatch_log_subscription_filter" "falco_to_eb" {
  name            = "conote-falco-high-to-eventbridge"
  log_group_name  = aws_cloudwatch_log_group.falco.name
  filter_pattern  = ""
  destination_arn = aws_lambda_function.falco_bridge.arn
  depends_on      = [aws_lambda_permission.cw_to_falco_bridge]
}

# ---------- 2. Playbook A: Auto-Revert Open Admin Port ----------
resource "aws_iam_role" "playbook_a" {
  name               = "conote-remediate-sg"
  assume_role_policy = data.aws_iam_policy_document.lambda_assume.json
}
resource "aws_iam_role_policy_attachment" "playbook_a_logs" {
  role       = aws_iam_role.playbook_a.name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
}
resource "aws_iam_role_policy" "playbook_a" {
  name = "least-privilege-sg-revert"
  role = aws_iam_role.playbook_a.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid      = "InspectAndRevokeIngress"
        Effect   = "Allow"
        Action   = ["ec2:DescribeSecurityGroups", "ec2:RevokeSecurityGroupIngress", "ec2:CreateTags"]
        Resource = "*"
      },
      {
        Sid      = "SendToDLQ"
        Effect   = "Allow"
        Action   = ["sqs:SendMessage"]
        Resource = aws_sqs_queue.remediation_dlq.arn
      }
    ]
  })
}

resource "aws_lambda_function" "playbook_a" {
  function_name    = "conote-playbook-a-revert-sg"
  role             = aws_iam_role.playbook_a.arn
  runtime          = "python3.12"
  handler          = "playbook_a_sg.handler"
  filename         = data.archive_file.playbook_a.output_path
  source_code_hash = data.archive_file.playbook_a.output_base64sha256
  timeout          = 30
  environment { variables = { DRY_RUN = "false" } }
  dead_letter_config { target_arn = aws_sqs_queue.remediation_dlq.arn }
}

resource "aws_cloudwatch_event_rule" "playbook_a" {
  name        = "conote-m4-sg-ingress-opened"
  description = "Trigger Playbook A when AuthorizeSecurityGroupIngress is called"
  event_pattern = jsonencode({
    source      = ["aws.ec2"]
    detail-type = ["AWS API Call via CloudTrail"]
    detail = {
      eventSource = ["ec2.amazonaws.com"]
      eventName   = ["AuthorizeSecurityGroupIngress"]
    }
  })
}

resource "aws_cloudwatch_event_target" "playbook_a" {
  rule      = aws_cloudwatch_event_rule.playbook_a.name
  target_id = "PlaybookARevertSG"
  arn       = aws_lambda_function.playbook_a.arn
  retry_policy {
    maximum_retry_attempts       = 2
    maximum_event_age_in_seconds = 300
  }
  dead_letter_config { arn = aws_sqs_queue.remediation_dlq.arn }
}

resource "aws_lambda_permission" "eb_to_playbook_a" {
  statement_id  = "AllowEventBridgeInvokePlaybookA"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.playbook_a.function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.playbook_a.arn
}

# ---------- 3. Playbook B: Quarantine Compromised Pod ----------
resource "aws_iam_role" "playbook_b" {
  name               = "conote-remediate-pod"
  assume_role_policy = data.aws_iam_policy_document.lambda_assume.json
}
resource "aws_iam_role_policy_attachment" "playbook_b_logs" {
  role       = aws_iam_role.playbook_b.name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
}
resource "aws_iam_role_policy" "playbook_b" {
  name = "least-privilege-eks-describe"
  role = aws_iam_role.playbook_b.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid      = "DescribeClusterOnly"
        Effect   = "Allow"
        Action   = ["eks:DescribeCluster"]
        Resource = "arn:aws:eks:eu-west-1:${local.m4_acct}:cluster/conote-eks"
      },
      {
        Sid      = "SendToDLQ"
        Effect   = "Allow"
        Action   = ["sqs:SendMessage"]
        Resource = aws_sqs_queue.remediation_dlq.arn
      }
    ]
  })
}

# EKS Access Entry: allows Playbook B role into EKS API, RBAC-scoped to namespace conote only
resource "aws_eks_access_entry" "playbook_b" {
  cluster_name  = "conote-eks"
  principal_arn     = aws_iam_role.playbook_b.arn
  kubernetes_groups = ["conote-remediators"]
  type              = "STANDARD"
}

resource "aws_lambda_function" "playbook_b" {
  function_name    = "conote-playbook-b-isolate-pod"
  role             = aws_iam_role.playbook_b.arn
  runtime          = "python3.12"
  handler          = "playbook_b_pod.handler"
  filename         = data.archive_file.playbook_b.output_path
  source_code_hash = data.archive_file.playbook_b.output_base64sha256
  timeout          = 30
  environment { variables = { CLUSTER_NAME = "conote-eks", DRY_RUN = "false" } }
  dead_letter_config { target_arn = aws_sqs_queue.remediation_dlq.arn }
}

resource "aws_cloudwatch_event_rule" "playbook_b" {
  name        = "conote-m4-falco-high-severity"
  description = "Trigger Playbook B on Critical/Error Falco alerts in conote namespace"
  event_pattern = jsonencode({
    source      = ["conote.falco"]
    detail-type = ["Falco Runtime Alert"]
    detail      = { priority = ["Critical", "Error"] }
  })
}

resource "aws_cloudwatch_event_target" "playbook_b" {
  rule      = aws_cloudwatch_event_rule.playbook_b.name
  target_id = "PlaybookBIsolatePod"
  arn       = aws_lambda_function.playbook_b.arn
  retry_policy {
    maximum_retry_attempts       = 2
    maximum_event_age_in_seconds = 300
  }
  dead_letter_config { arn = aws_sqs_queue.remediation_dlq.arn }
}

resource "aws_lambda_permission" "eb_to_playbook_b" {
  statement_id  = "AllowEventBridgeInvokePlaybookB"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.playbook_b.function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.playbook_b.arn
}

# ---------- 4. Playbook C: Revoke Compromised Role Sessions ----------
resource "aws_iam_role" "playbook_c" {
  name               = "conote-remediate-iam"
  assume_role_policy = data.aws_iam_policy_document.lambda_assume.json
}
resource "aws_iam_role_policy_attachment" "playbook_c_logs" {
  role       = aws_iam_role.playbook_c.name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
}
resource "aws_iam_role_policy" "playbook_c" {
  name = "least-privilege-revoke-sessions"
  role = aws_iam_role.playbook_c.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid      = "AttachRevocationPolicyOnly"
        Effect   = "Allow"
        Action   = ["iam:GetRole", "iam:GetRolePolicy", "iam:PutRolePolicy"]
        Resource = "arn:aws:iam::${local.m4_acct}:role/conote-*"
      },
      {
        Sid      = "DenyTouchingAdminRole"
        Effect   = "Deny"
        Action   = ["iam:PutRolePolicy", "iam:DeleteRolePolicy"]
        Resource = "arn:aws:iam::${local.m4_acct}:role/conote-admin"
      },
      {
        Sid      = "SendToDLQ"
        Effect   = "Allow"
        Action   = ["sqs:SendMessage"]
        Resource = aws_sqs_queue.remediation_dlq.arn
      }
    ]
  })
}

resource "aws_lambda_function" "playbook_c" {
  function_name    = "conote-playbook-c-revoke-sessions"
  role             = aws_iam_role.playbook_c.arn
  runtime          = "python3.12"
  handler          = "playbook_c_iam.handler"
  filename         = data.archive_file.playbook_c.output_path
  source_code_hash = data.archive_file.playbook_c.output_base64sha256
  timeout          = 30
  environment { variables = { DRY_RUN = "false" } }
  dead_letter_config { target_arn = aws_sqs_queue.remediation_dlq.arn }
}

resource "aws_cloudwatch_event_rule" "playbook_c" {
  name        = "conote-m4-compromised-role"
  description = "Trigger Playbook C when a Co-note IAM role is flagged for session revocation"
  event_pattern = jsonencode({
    source      = ["conote.iam"]
    detail-type = ["Compromised Role Detected"]
  })
}

resource "aws_cloudwatch_event_target" "playbook_c" {
  rule      = aws_cloudwatch_event_rule.playbook_c.name
  target_id = "PlaybookCRevokeSessions"
  arn       = aws_lambda_function.playbook_c.arn
  retry_policy {
    maximum_retry_attempts       = 2
    maximum_event_age_in_seconds = 300
  }
  dead_letter_config { arn = aws_sqs_queue.remediation_dlq.arn }
}

resource "aws_lambda_permission" "eb_to_playbook_c" {
  statement_id  = "AllowEventBridgeInvokePlaybookC"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.playbook_c.function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.playbook_c.arn
}

output "remediation_dlq_url" { value = aws_sqs_queue.remediation_dlq.url }
output "playbook_a_function" { value = aws_lambda_function.playbook_a.function_name }
output "playbook_b_function" { value = aws_lambda_function.playbook_b.function_name }
output "playbook_c_function" { value = aws_lambda_function.playbook_c.function_name }
output "playbook_b_role_arn" { value = aws_iam_role.playbook_b.arn }
