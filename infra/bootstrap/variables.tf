# passed at plan time so no .tf file hard-codes the account
variable "account_id" {
  type = string

  validation {
    condition     = can(regex("^[0-9]{12}$", var.account_id))
    error_message = "account_id must be 12 digits."
  }
}

variable "region" {
  type    = string
  default = "eu-north-1"

  validation {
    condition     = var.region == "eu-north-1"
    error_message = "only eu-north-1 is used."
  }
}

# github ids for the oidc trust (repo created after 2026-07-15: immutable sub format)
variable "github_owner" {
  type    = string
  default = "nikalolo"
}

variable "github_owner_id" {
  type    = string
  default = "210658896"
}

variable "github_repo" {
  type    = string
  default = "secure-java-api"
}

variable "github_repo_id" {
  type    = string
  default = "1453137526"
}
