output "webhook_url" {
  description = "URL GitHub posts workflow_run events to."
  value       = local.webhook_url
}

output "webhook_secret" {
  description = "Webhook secret. Only needed if you set the GitHub App's own webhook by hand (create_github_webhook = false)."
  value       = random_password.webhook_secret.result
  sensitive   = true
}

output "ecr_repository_url" {
  description = "Push the relay image here, tagged relay_image_tag."
  value       = aws_ecr_repository.relay.repository_url
}

output "load_balancer_dns_name" {
  description = "Point relay_hostname at this if route53_zone_id is not set."
  value       = aws_lb.relay.dns_name
}

output "task_role_arn" {
  description = "IAM role the relay logs in to Vault as."
  value       = aws_iam_role.task.arn
}

output "vault_policy" {
  description = "The relay's revoke-only Vault policy."
  value       = vault_policy.relay.name
}

output "log_group" {
  description = "CloudWatch Logs group for the relay and Vault Proxy."
  value       = aws_cloudwatch_log_group.relay.name
}
