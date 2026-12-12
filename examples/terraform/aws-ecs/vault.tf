# The relay's only permission: revoke and close a run's tokens.
resource "vault_policy" "relay" {
  namespace = var.vault_namespace
  name      = var.vault_policy_name
  policy    = <<-EOT
    path "${var.github_app_mount}/runs/+/revoke" {
      capabilities = ["update"]
    }
  EOT
}

# The relay logs in with the ECS task role through Vault's AWS IAM auth method,
# so there is no long-lived Vault token to store or renew. The Vault Proxy
# sidecar in ecs.tf does the login and keeps the token fresh.
resource "vault_auth_backend" "aws" {
  count = var.create_vault_aws_auth_backend ? 1 : 0

  namespace   = var.vault_namespace
  type        = "aws"
  path        = var.vault_aws_auth_path
  description = "AWS IAM logins for github-app-webhook-relay"
}

# With no access_key, Vault uses its own AWS credentials (instance profile, task
# role or environment) to check logins. They need iam:GetRole on the task role.
resource "vault_aws_auth_backend_client" "aws" {
  count = var.create_vault_aws_auth_backend ? 1 : 0

  namespace                  = var.vault_namespace
  backend                    = vault_auth_backend.aws[0].path
  iam_server_id_header_value = var.vault_iam_server_id_header_value
}

resource "vault_aws_auth_backend_role" "relay" {
  namespace = var.vault_namespace
  backend   = var.create_vault_aws_auth_backend ? vault_auth_backend.aws[0].path : var.vault_aws_auth_path
  role      = var.name
  auth_type = "iam"

  bound_iam_principal_arns = [aws_iam_role.task.arn]

  token_policies = [vault_policy.relay.name]
  token_ttl      = 3600
  token_max_ttl  = 14400
  # Vault Proxy logs in again when the token reaches its max TTL.
  token_no_default_policy = true
}
