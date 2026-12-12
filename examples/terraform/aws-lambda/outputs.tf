output "webhook_url" {
  description = "URL GitHub posts workflow_run events to."
  value       = local.webhook_url
}

output "webhook_secret" {
  description = "Webhook secret. Only needed if you set the GitHub App's own webhook by hand (create_github_webhook = false)."
  value       = random_password.webhook_secret.result
  sensitive   = true
}

output "worker_role_arn" {
  description = "IAM role the worker logs in to Vault as."
  value       = aws_iam_role.worker.arn
}

output "dead_letter_queue_url" {
  description = "Runs whose revoke failed max_receive_count times. Alarm on its depth."
  value       = aws_sqs_queue.dlq.url
}

output "vault_policy" {
  description = "The worker's revoke-only Vault policy."
  value       = vault_policy.relay.name
}

output "log_groups" {
  description = "CloudWatch Logs groups of the two functions."
  value       = [aws_cloudwatch_log_group.receiver.name, aws_cloudwatch_log_group.worker.name]
}
