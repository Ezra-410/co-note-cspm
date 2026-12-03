# =============================================================================
# Break-glass / human administrative role (Final Challenge Phase 1 / Lab 4 M1)
#   - Requires MFA authentication (aws:MultiFactorAuthPresent = true)
#   - Replaces permanent AdministratorAccess attached directly to user Ezra
# =============================================================================
resource "aws_iam_role" "conote_admin" {
  name                 = "conote-admin"
  description          = "MFA-gated administrative role for Co-note environment management"
  max_session_duration = 3600

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { AWS = local.admin_arn }
      Action    = "sts:AssumeRole"
      Condition = {
        Bool = { "aws:MultiFactorAuthPresent" = "true" }
      }
    }]
  })
}

resource "aws_iam_role_policy_attachment" "conote_admin_policy" {
  role       = aws_iam_role.conote_admin.name
  policy_arn = "${local.aws_policy}/AdministratorAccess"
}

output "conote_admin_role_arn" {
  value = aws_iam_role.conote_admin.arn
}
