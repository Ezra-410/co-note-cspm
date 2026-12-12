# Milestone 1 - CSPM fixes on Lab 05 resources
data "aws_kms_alias" "monitoring" { name = "alias/conote-monitoring" }

resource "aws_cloudwatch_log_data_protection_policy" "eks" {
  log_group_name = aws_cloudwatch_log_group.eks.name
  policy_document = jsonencode({
    Name = "conote-eks-data-protection", Version = "2021-06-01"
    Statement = [
      { Sid = "Audit", DataIdentifier = ["arn:aws:dataprotection::aws:data-identifier/EmailAddress"],
        Operation = { Audit = { FindingsDestination = {} } } },
      { Sid = "Redact", DataIdentifier = ["arn:aws:dataprotection::aws:data-identifier/EmailAddress"],
        Operation = { Deidentify = { MaskConfig = {} } } }
    ]
  })
}

resource "aws_ecr_registry_scanning_configuration" "basic" {
  scan_type = "BASIC"
  rule {
    scan_frequency = "SCAN_ON_PUSH"
    repository_filter {
      filter      = "*"
      filter_type = "WILDCARD"
    }
  }
}
