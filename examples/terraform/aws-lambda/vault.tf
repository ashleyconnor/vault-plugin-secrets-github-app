# The worker's only permission: revoke and close a run's tokens.
resource "vault_policy" "relay" {
  name   = var.vault_policy_name
  policy = <<-EOT
    path "${var.github_app_mount}/runs/+/revoke" {
      capabilities = ["update"]
    }
  EOT
}

# The worker logs in with its execution role through Vault's AWS IAM auth
# method, so there is no long-lived Vault token. HashiCorp's Vault Lambda
# extension (lambda.tf) does the login and caches the token between calls.
resource "vault_auth_backend" "aws" {
  count = var.create_vault_aws_auth_backend ? 1 : 0

  type        = "aws"
  path        = var.vault_aws_auth_path
  description = "AWS IAM logins for github-app-webhook-relay"
}

# With no access_key, Vault uses its own AWS credentials (instance profile, task
# role or environment) to check logins. They need iam:GetRole on the worker role.
resource "vault_aws_auth_backend_client" "aws" {
  count = var.create_vault_aws_auth_backend ? 1 : 0

  backend                    = vault_auth_backend.aws[0].path
  iam_server_id_header_value = var.vault_iam_server_id_header_value
}

resource "vault_aws_auth_backend_role" "worker" {
  backend   = var.create_vault_aws_auth_backend ? vault_auth_backend.aws[0].path : var.vault_aws_auth_path
  role      = "${var.name}-worker"
  auth_type = "iam"

  bound_iam_principal_arns = [aws_iam_role.worker.arn]

  token_policies          = [vault_policy.relay.name]
  token_ttl               = 900
  token_max_ttl           = 3600
  token_no_default_policy = true
}
