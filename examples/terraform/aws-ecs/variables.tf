variable "name" {
  description = "Name for the AWS resources (ECS service, load balancer, roles, log group)."
  type        = string
  default     = "github-app-webhook-relay"
}

variable "aws_region" {
  description = "AWS region to deploy into."
  type        = string
}

# --- Network ----------------------------------------------------------------

variable "vpc_id" {
  description = "VPC for the load balancer and the task."
  type        = string
}

variable "public_subnet_ids" {
  description = "Subnets for the internet-facing load balancer (at least two, in different AZs)."
  type        = list(string)
}

variable "private_subnet_ids" {
  description = "Subnets for the task. They need a route to Vault, ECR, Secrets Manager and CloudWatch Logs (a NAT gateway or VPC endpoints)."
  type        = list(string)
}

variable "certificate_arn" {
  description = "ACM certificate for relay_hostname, served by the load balancer."
  type        = string
}

variable "relay_hostname" {
  description = "Public hostname for the relay, such as github-relay.example.com. GitHub posts to https://<relay_hostname>/webhook."
  type        = string
}

variable "route53_zone_id" {
  description = "Route 53 hosted zone to create relay_hostname in. Leave null to create the DNS record yourself, pointing at the load_balancer_dns_name output."
  type        = string
  default     = null
}

variable "restrict_ingress_to_github" {
  description = "Allow HTTPS to the load balancer only from GitHub's webhook IPv4 ranges (from the GitHub meta API). Set false if something else sits in front, such as a WAF or CDN."
  type        = bool
  default     = true
}

# --- Task -------------------------------------------------------------------

variable "relay_image_tag" {
  description = "Tag of the relay image in the ECR repository this example creates. See the README for building and pushing it."
  type        = string
  default     = "v0.0.1"
}

variable "cpu_architecture" {
  description = "ARM64 or X86_64. Must match the platform the relay image was built for."
  type        = string
  default     = "ARM64"

  validation {
    condition     = contains(["ARM64", "X86_64"], var.cpu_architecture)
    error_message = "cpu_architecture must be ARM64 or X86_64."
  }
}

variable "vault_image" {
  description = "Image for the Vault Proxy sidecar."
  type        = string
  default     = "hashicorp/vault:1.21"
}

variable "log_retention_days" {
  description = "CloudWatch Logs retention for both containers."
  type        = number
  default     = 30
}

# --- Vault ------------------------------------------------------------------

variable "vault_addr" {
  description = "Vault address the task reaches, such as https://vault.example.com:8200. Usually the same as VAULT_ADDR for the provider."
  type        = string
}

variable "vault_namespace" {
  description = "Vault Enterprise or HCP namespace of the secrets engine and auth method. Leave null for open-source Vault."
  type        = string
  default     = null
}

variable "github_app_mount" {
  description = "Mount path of the github-app secrets engine."
  type        = string
  default     = "github-app"
}

variable "create_vault_aws_auth_backend" {
  description = "Mount a dedicated AWS auth method at vault_aws_auth_path. Set false to add the relay's role to an AWS auth method you already have."
  type        = bool
  default     = true
}

variable "vault_aws_auth_path" {
  description = "Path of the AWS auth method the relay logs in with."
  type        = string
  default     = "aws-github-app-relay"
}

variable "vault_iam_server_id_header_value" {
  description = "Value of X-Vault-AWS-IAM-Server-ID that Vault requires on AWS IAM logins, to stop a signed login request being replayed against another Vault. Usually Vault's hostname. Leave null to not require one."
  type        = string
  default     = null
}

variable "vault_policy_name" {
  description = "Name of the relay's revoke-only Vault policy."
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
