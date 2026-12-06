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
