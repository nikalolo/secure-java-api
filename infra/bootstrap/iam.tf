# github actions oidc: no long-lived aws keys anywhere. every arn is built from variables so the
# policies are known at plan time and scripts/iac_policy.py can check them before apply.
locals {
  claim             = "token.actions.githubusercontent.com"
  oidc_provider_arn = "arn:aws:iam::${var.account_id}:oidc-provider/${local.claim}"
  repo_sub          = "repo:${var.github_owner}@${var.github_owner_id}/${var.github_repo}@${var.github_repo_id}"
  state_bucket_arn  = "arn:aws:s3:::sja-tfstate-${var.account_id}"
  app_bucket_arn    = "arn:aws:s3:::sja-app-${var.account_id}"
  plan_role_arn     = "arn:aws:iam::${var.account_id}:role/sja-tf-plan"
  apply_role_arn    = "arn:aws:iam::${var.account_id}:role/sja-tf-apply"

  # what terraform reads to refresh a bucket and its sub-resources
  bucket_config_reads = [
    "s3:GetAccelerateConfiguration",
    "s3:GetBucketAcl",
    "s3:GetBucketCORS",
    "s3:GetBucketLocation",
    "s3:GetBucketLogging",
    "s3:GetBucketNotification",
    "s3:GetBucketObjectLockConfiguration",
    "s3:GetBucketOwnershipControls",
    "s3:GetBucketPolicy",
    "s3:GetBucketPolicyStatus",
    "s3:GetBucketPublicAccessBlock",
    "s3:GetBucketRequestPayment",
    "s3:GetBucketTagging",
    "s3:GetBucketVersioning",
    "s3:GetBucketWebsite",
    "s3:GetEncryptionConfiguration",
    "s3:GetLifecycleConfiguration",
    "s3:GetReplicationConfiguration",
  ]
}

resource "aws_iam_openid_connect_provider" "github" {
  url            = "https://${local.claim}"
  client_id_list = ["sts.amazonaws.com"]
}

# plan role: pull requests (sub pull_request) and main (sub ref:refs/heads/main). the pull_request
# sub is the same for every pr, so actor_id is what keeps fork and dependabot prs out.
data "aws_iam_policy_document" "plan_trust" {
  statement {
    effect  = "Allow"
    actions = ["sts:AssumeRoleWithWebIdentity"]

    principals {
      type        = "Federated"
      identifiers = [local.oidc_provider_arn]
    }

    condition {
      test     = "StringEquals"
      variable = "${local.claim}:aud"
      values   = ["sts.amazonaws.com"]
    }

    condition {
      test     = "StringEquals"
      variable = "${local.claim}:sub"
      values   = ["${local.repo_sub}:pull_request", "${local.repo_sub}:ref:refs/heads/main"]
    }

    condition {
      test     = "StringEquals"
      variable = "${local.claim}:actor_id"
      values   = [var.github_owner_id]
    }
  }
}

# apply role: only the apply job in infra-apply.yml on main, after approval in environment aws-apply.
# ref repeats github's environment branch rule on the aws side.
data "aws_iam_policy_document" "apply_trust" {
  statement {
    effect  = "Allow"
    actions = ["sts:AssumeRoleWithWebIdentity"]

    principals {
      type        = "Federated"
      identifiers = [local.oidc_provider_arn]
    }

    condition {
      test     = "StringEquals"
      variable = "${local.claim}:aud"
      values   = ["sts.amazonaws.com"]
    }

    condition {
      test     = "StringEquals"
      variable = "${local.claim}:sub"
      values   = ["${local.repo_sub}:environment:aws-apply"]
    }

    condition {
      test     = "StringEquals"
      variable = "${local.claim}:ref"
      values   = ["refs/heads/main"]
    }

    condition {
      test     = "StringEquals"
      variable = "${local.claim}:job_workflow_ref"
      values   = ["${var.github_owner}/${var.github_repo}/.github/workflows/infra-apply.yml@refs/heads/main"]
    }

    condition {
      test     = "StringEquals"
      variable = "${local.claim}:actor_id"
      values   = [var.github_owner_id]
    }
  }
}

# read only: state objects, bucket settings, the account public access block, its own iam config
data "aws_iam_policy_document" "plan_permissions" {
  statement {
    sid       = "ListBuckets"
    actions   = ["s3:ListBucket"]
    resources = [local.state_bucket_arn, local.app_bucket_arn]
  }

  statement {
    sid     = "ReadState"
    actions = ["s3:GetObject"]
    resources = [
      "${local.state_bucket_arn}/bootstrap/terraform.tfstate",
      "${local.state_bucket_arn}/app/terraform.tfstate",
      "${local.state_bucket_arn}/app/last-applied-sha",
    ]
  }

  statement {
    sid       = "ReadBucketConfig"
    actions   = local.bucket_config_reads
    resources = [local.state_bucket_arn, local.app_bucket_arn]
  }

  # an account-level action: "*" is the only resource it accepts
  statement {
    sid       = "ReadAccountPublicAccessBlock"
    actions   = ["s3:GetAccountPublicAccessBlock"]
    resources = ["*"]
  }

  statement {
    sid = "ReadOwnRoles"
    actions = [
      "iam:GetRole",
      "iam:GetRolePolicy",
      "iam:ListAttachedRolePolicies",
      "iam:ListRolePolicies",
    ]
    resources = [local.plan_role_arn, local.apply_role_arn]
  }

  statement {
    sid       = "ReadOidcProvider"
    actions   = ["iam:GetOpenIDConnectProvider"]
    resources = [local.oidc_provider_arn]
  }
}

# app root only: its state keys and the app bucket. no iam, so it can't widen its own rights.
data "aws_iam_policy_document" "apply_permissions" {
  statement {
    sid       = "ListBuckets"
    actions   = ["s3:ListBucket"]
    resources = [local.state_bucket_arn, local.app_bucket_arn]
  }

  statement {
    sid     = "AppState"
    actions = ["s3:GetObject", "s3:PutObject", "s3:*"]
    resources = [
      "${local.state_bucket_arn}/app/terraform.tfstate",
      "${local.state_bucket_arn}/app/last-applied-sha",
    ]
  }

  statement {
    sid       = "AppStateLock"
    actions   = ["s3:DeleteObject", "s3:GetObject", "s3:PutObject"]
    resources = ["${local.state_bucket_arn}/app/terraform.tfstate.tflock"]
  }

  statement {
    sid       = "ReadAppBucketConfig"
    actions   = local.bucket_config_reads
    resources = [local.app_bucket_arn]
  }

  statement {
    sid = "ManageAppBucket"
    actions = [
      "s3:CreateBucket",
      "s3:DeleteBucket",
      "s3:DeleteBucketPolicy",
      "s3:PutBucketOwnershipControls",
      "s3:PutBucketPolicy",
      "s3:PutBucketPublicAccessBlock",
      "s3:PutBucketTagging",
      "s3:PutBucketVersioning",
      "s3:PutEncryptionConfiguration",
      "s3:PutLifecycleConfiguration",
    ]
    resources = [local.app_bucket_arn]
  }
}

resource "aws_iam_role" "plan" {
  name                 = "sja-tf-plan"
  description          = "read-only terraform plan from github actions"
  assume_role_policy   = data.aws_iam_policy_document.plan_trust.json
  max_session_duration = 3600

  depends_on = [aws_iam_openid_connect_provider.github]
}

resource "aws_iam_role_policy" "plan" {
  name   = "terraform-plan-read"
  role   = aws_iam_role.plan.name
  policy = data.aws_iam_policy_document.plan_permissions.json
}

resource "aws_iam_role" "apply" {
  name                 = "sja-tf-apply"
  description          = "terraform apply of the app root from github actions after approval"
  assume_role_policy   = data.aws_iam_policy_document.apply_trust.json
  max_session_duration = 3600

  depends_on = [aws_iam_openid_connect_provider.github]
}

resource "aws_iam_role_policy" "apply" {
  name   = "terraform-apply-app"
  role   = aws_iam_role.apply.name
  policy = data.aws_iam_policy_document.apply_permissions.json
}
