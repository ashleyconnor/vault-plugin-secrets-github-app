terraform {
  required_version = ">= 1.9"

  required_providers {
    archive = {
      source  = "hashicorp/archive"
      version = ">= 2.4"
    }
    aws = {
      source  = "hashicorp/aws"
      version = ">= 6.0"
    }
    github = {
      source  = "integrations/github"
      version = ">= 6.0"
    }
    random = {
      source  = "hashicorp/random"
      version = ">= 3.6"
    }
    vault = {
      source  = "hashicorp/vault"
      version = ">= 5.0"
    }
  }
}

provider "aws" {
  region = var.aws_region
}

# Reads GITHUB_TOKEN. Creating an organization webhook needs the admin:org_hook
# scope; repository webhooks need admin:repo_hook.
provider "github" {
  owner = var.github_owner
}

# Reads VAULT_ADDR and VAULT_TOKEN. The token needs to write policies and, when
# create_vault_aws_auth_backend is true, to mount and configure auth methods.
provider "vault" {}
