terraform {
  required_version = ">= 1.16.0, < 2.0.0"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "6.73.0"
    }
  }

  # Local state, git-ignored. The lab lives for a few weeks and is then destroyed, and the
  # state holds no secrets (no keys, no passwords), so a state bucket would be more to
  # build and protect than it saves.
}

provider "aws" {
  region = var.region

  default_tags {
    tags = {
      Project   = "home-security-lab"
      ManagedBy = "terraform"
    }
  }
}
