variable "name" {
  description = "Prefix for the AWS resources (functions, queues, roles, log groups)."
  type        = string
  default     = "github-app-webhook-relay"
}

variable "aws_region" {
  description = "AWS region to deploy into. The Vault Lambda extension layer must be published there."
  type        = string
}

# --- Functions --------------------------------------------------------------

variable "bootstrap_path" {
  description = "The relay's Lambda binary, built with `make lambda` (a file named bootstrap for the provided.al2023 runtime)."
  type        = string
  default     = "../../../bin/lambda/bootstrap"
}

variable "architecture" {
  description = "arm64 or x86_64. Must match the GOARCH bootstrap was built for."
  type        = string
  default     = "arm64"

  validation {
    condition     = contains(["arm64", "x86_64"], var.architecture)
    error_message = "architecture must be arm64 or x86_64."
  }
}

variable "vault_lambda_extension_version" {
  description = "Version of HashiCorp's vault-lambda-extension layer for the chosen architecture. See https://developer.hashicorp.com/vault/docs/deploy/aws/lambda-extension for the latest."
  type        = number
  default     = 6 # arm64; the x86_64 layer was at 18 on 2026-12-12
}

variable "max_receive_count" {
  description = "How many times the worker tries a run's revoke before the message goes to the dead-letter queue."
  type        = number
  default     = 5
}

variable "log_retention_days" {
  description = "CloudWatch Logs retention for both functions."
  type        = number
  default     = 30
}

# --- Vault ------------------------------------------------------------------

variable "vault_addr" {
  description = "Vault address the worker reaches, such as https://vault.example.com:8200. Usually the same as VAULT_ADDR for the provider."
  type        = string
}

variable "github_app_mount" {
  description = "Mount path of the github-app secrets engine."
  type        = string
  default     = "github-app"
}

variable "create_vault_aws_auth_backend" {
  description = "Mount a dedicated AWS auth method at vault_aws_auth_path. Set false to add the worker's role to an AWS auth method you already have."
  type        = bool
  default     = true
}

variable "vault_aws_auth_path" {
  description = "Path of the AWS auth method the worker logs in with."
  type        = string
  default     = "aws-github-app-relay"
}

variable "vault_iam_server_id_header_value" {
  description = "Value of X-Vault-AWS-IAM-Server-ID that Vault requires on AWS IAM logins, to stop a signed login request being replayed against another Vault. Usually Vault's hostname. Leave null to not require one."
  type        = string
  default     = null
}

variable "vault_policy_name" {
  description = "Name of the worker's revoke-only Vault policy."
  type        = string
  default     = "github-app-relay"
}

# --- GitHub -----------------------------------------------------------------

variable "github_owner" {
  description = "GitHub organization (or user, with github_repositories set) that owns the webhook."
  type        = string
}

variable "github_repositories" {
  description = "Repositories to add a webhook to. Leave empty for one organization webhook covering every repository in github_owner."
  type        = list(string)
  default     = []
}

variable "create_github_webhook" {
  description = "Create the webhook in GitHub. Set false to use the GitHub App's own webhook instead: set its URL and secret by hand from the webhook_url and webhook_secret outputs."
  type        = bool
  default     = true
}
