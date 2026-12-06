provider "aws" {
  region = var.region
  # refuses to plan or apply with credentials for any other account
  allowed_account_ids = [var.account_id]
}
