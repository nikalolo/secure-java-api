terraform {
  required_version = "~> 1.17.2"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "= 6.73.0"
    }
  }

  # bucket, key and region come from -backend-config at init
  backend "s3" {
    use_lockfile = true
    encrypt      = true
  }
}
