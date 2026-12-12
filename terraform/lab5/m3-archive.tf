# =====================================================================
# Lab 5 - Milestone 3 Step 2: immutable copy of the audit logs
#  - A second CloudTrail trail writes to a dedicated archive bucket
#  - S3 Object Lock (WORM): no object version can be deleted or
#    overwritten before its retention period ends
#  - Log file validation: SHA-256 digest files prove nothing was altered
#
# Lab constraint: single AWS account on the Free plan, so the archive is a
# separate, locked bucket + the copy held in the SIEM outside AWS.
# Production: this bucket lives in a separate log-archive account
# (AWS Organizations / Control Tower) in COMPLIANCE mode.
# GOVERNANCE mode is used here so the lab can be fully deleted at the end.
# =====================================================================

resource "aws_s3_bucket" "audit_archive" {
  bucket              = "conote-audit-archive-${local.m3_account}"
  object_lock_enabled = true
  force_destroy       = true # lab clean-up only
  tags                = { Purpose = "Immutable audit log archive - Lab 5 M3" }
}

resource "aws_s3_bucket_versioning" "audit_archive" {
  bucket = aws_s3_bucket.audit_archive.id
  versioning_configuration { status = "Enabled" }
}

resource "aws_s3_bucket_object_lock_configuration" "audit_archive" {
  bucket = aws_s3_bucket.audit_archive.id
  rule {
    default_retention {
      mode = "GOVERNANCE"
      days = 7
    }
  }
  depends_on = [aws_s3_bucket_versioning.audit_archive]
}

resource "aws_s3_bucket_public_access_block" "audit_archive" {
  bucket                  = aws_s3_bucket.audit_archive.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_server_side_encryption_configuration" "audit_archive" {
  bucket = aws_s3_bucket.audit_archive.id
  rule {
    apply_server_side_encryption_by_default { sse_algorithm = "AES256" }
  }
}

resource "aws_s3_bucket_lifecycle_configuration" "audit_archive" {
  bucket = aws_s3_bucket.audit_archive.id
  rule {
    id     = "lab-cost-control"
    status = "Enabled"
    filter {}
    expiration { days = 30 }
    noncurrent_version_expiration { noncurrent_days = 30 }
  }
}

data "aws_iam_policy_document" "audit_archive" {
  statement {
    sid       = "CloudTrailAclCheck"
    actions   = ["s3:GetBucketAcl"]
    resources = [aws_s3_bucket.audit_archive.arn]
    principals {
      type        = "Service"
      identifiers = ["cloudtrail.amazonaws.com"]
    }
    condition {
      test     = "StringEquals"
      variable = "aws:SourceArn"
      values   = ["arn:aws:cloudtrail:eu-west-1:${local.m3_account}:trail/conote-audit-archive"]
    }
  }
  statement {
    sid       = "CloudTrailWrite"
    actions   = ["s3:PutObject"]
    resources = ["${aws_s3_bucket.audit_archive.arn}/AWSLogs/${local.m3_account}/*"]
    principals {
      type        = "Service"
      identifiers = ["cloudtrail.amazonaws.com"]
    }
    condition {
      test     = "StringEquals"
      variable = "s3:x-amz-acl"
      values   = ["bucket-owner-full-control"]
    }
    condition {
      test     = "StringEquals"
      variable = "aws:SourceArn"
      values   = ["arn:aws:cloudtrail:eu-west-1:${local.m3_account}:trail/conote-audit-archive"]
    }
  }
  statement {
    sid       = "DenyInsecureTransport"
    effect    = "Deny"
    actions   = ["s3:*"]
    resources = [aws_s3_bucket.audit_archive.arn, "${aws_s3_bucket.audit_archive.arn}/*"]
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

resource "aws_s3_bucket_policy" "audit_archive" {
  bucket     = aws_s3_bucket.audit_archive.id
  policy     = data.aws_iam_policy_document.audit_archive.json
  depends_on = [aws_s3_bucket_public_access_block.audit_archive]
}

resource "aws_cloudtrail" "audit_archive" {
  name                          = "conote-audit-archive"
  s3_bucket_name                = aws_s3_bucket.audit_archive.id
  is_multi_region_trail         = true
  include_global_service_events = true
  enable_log_file_validation    = true
  depends_on = [
    aws_s3_bucket_policy.audit_archive,
    aws_s3_bucket_object_lock_configuration.audit_archive,
  ]
}

output "audit_archive_bucket" { value = aws_s3_bucket.audit_archive.id }
output "audit_archive_trail" { value = aws_cloudtrail.audit_archive.arn }
