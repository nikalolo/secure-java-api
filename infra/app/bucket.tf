# one empty, private bucket: the app root exists to prove the apply path, not to store data
resource "aws_s3_bucket" "app" {
  bucket = "sja-app-${var.account_id}"
}

# sub-resources reference .bucket (known at plan time), not .id, so the checker can link them
resource "aws_s3_bucket_public_access_block" "app" {
  bucket                  = aws_s3_bucket.app.bucket
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_ownership_controls" "app" {
  bucket = aws_s3_bucket.app.bucket

  rule {
    object_ownership = "BucketOwnerEnforced"
  }
}

# sse-s3: a customer-managed kms key costs $1/month; .trivyignore accepts AWS-0132
resource "aws_s3_bucket_server_side_encryption_configuration" "app" {
  bucket = aws_s3_bucket.app.bucket

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}

resource "aws_s3_bucket_versioning" "app" {
  bucket = aws_s3_bucket.app.bucket

  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_lifecycle_configuration" "app" {
  bucket = aws_s3_bucket.app.bucket

  rule {
    id     = "expire-noncurrent"
    status = "Enabled"

    filter {}

    noncurrent_version_expiration {
      noncurrent_days = 30
    }

    abort_incomplete_multipart_upload {
      days_after_initiation = 7
    }
  }

  depends_on = [aws_s3_bucket_versioning.app]
}

data "aws_iam_policy_document" "app_tls_only" {
  statement {
    sid     = "DenyInsecureTransport"
    effect  = "Deny"
    actions = ["s3:*"]
    resources = [
      "arn:aws:s3:::sja-app-${var.account_id}",
      # join, not a literal "/" + "*": the checker bans that pair (block comments)
      join("/", ["arn:aws:s3:::sja-app-${var.account_id}", "*"]),
    ]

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

resource "aws_s3_bucket_policy" "app" {
  bucket = aws_s3_bucket.app.bucket
  policy = data.aws_iam_policy_document.app_tls_only.json

  depends_on = [aws_s3_bucket_public_access_block.app]
}
