# The webhook secret GitHub signs each delivery with (X-Hub-Signature-256).
# It is in Terraform state: keep state somewhere encrypted with restricted access.
resource "random_password" "webhook_secret" {
  length  = 40
  special = false
}

locals {
  webhook_url = "https://${var.relay_hostname}/webhook"

  create_org_webhook   = var.create_github_webhook && length(var.github_repositories) == 0
  repositories_to_hook = var.create_github_webhook ? toset(var.github_repositories) : toset([])
}

# One webhook for every repository in the organization. The relay only acts on
# workflow_run "completed" events; it answers every other delivery 202.
resource "github_organization_webhook" "relay" {
  count = local.create_org_webhook ? 1 : 0

  active = true
  events = ["workflow_run"]

  configuration {
    url          = local.webhook_url
    content_type = "json"
    secret       = random_password.webhook_secret.result
    insecure_ssl = false
  }
}

# Or one webhook per repository.
resource "github_repository_webhook" "relay" {
  for_each = local.repositories_to_hook

  repository = each.value
  active     = true
  events     = ["workflow_run"]

  configuration {
    url          = local.webhook_url
    content_type = "json"
    secret       = random_password.webhook_secret.result
    insecure_ssl = false
  }
}

# GitHub's webhook source ranges, for the load balancer's security group.
data "github_ip_ranges" "this" {}
