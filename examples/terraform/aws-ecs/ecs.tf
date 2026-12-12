# One Fargate task with two containers:
#
#   vault-proxy  logs in to Vault with the task role (AWS IAM auth), keeps the
#                token fresh, and adds it to requests sent to 127.0.0.1:8100.
#   relay        checks the webhook signature and calls
#                <mount>/runs/<run_id>/revoke through the proxy. It never holds
#                a Vault token itself.
#
# Run one task. The relay keeps its retry queue and delivery IDs in memory;
# with more tasks a redelivery can land on another task and cost one extra,
# harmless revoke.

data "aws_region" "current" {}

resource "aws_ecr_repository" "relay" {
  name                 = var.name
  image_tag_mutability = "IMMUTABLE"

  image_scanning_configuration {
    scan_on_push = true
  }
}

resource "aws_secretsmanager_secret" "webhook_secret" {
  name_prefix = "${var.name}-webhook-secret-"
  description = "GitHub webhook secret for ${var.name}"
}

resource "aws_secretsmanager_secret_version" "webhook_secret" {
  secret_id     = aws_secretsmanager_secret.webhook_secret.id
  secret_string = random_password.webhook_secret.result
}

resource "aws_cloudwatch_log_group" "relay" {
  name              = "/ecs/${var.name}"
  retention_in_days = var.log_retention_days
}

# --- IAM --------------------------------------------------------------------

data "aws_iam_policy_document" "ecs_tasks_assume" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["ecs-tasks.amazonaws.com"]
    }
  }
}

# Used by ECS to pull the image, write logs and read the webhook secret.
resource "aws_iam_role" "execution" {
  name               = "${var.name}-execution"
  assume_role_policy = data.aws_iam_policy_document.ecs_tasks_assume.json
}

resource "aws_iam_role_policy_attachment" "execution" {
  role       = aws_iam_role.execution.name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AmazonECSTaskExecutionRolePolicy"
}

data "aws_iam_policy_document" "execution_secret" {
  statement {
    actions   = ["secretsmanager:GetSecretValue"]
    resources = [aws_secretsmanager_secret.webhook_secret.arn]
  }
}

resource "aws_iam_role_policy" "execution_secret" {
  name   = "read-webhook-secret"
  role   = aws_iam_role.execution.id
  policy = data.aws_iam_policy_document.execution_secret.json
}

# The task's own identity. It needs no AWS permissions: Vault's AWS auth method
# only checks a signed sts:GetCallerIdentity request made with it.
resource "aws_iam_role" "task" {
  name               = "${var.name}-task"
  assume_role_policy = data.aws_iam_policy_document.ecs_tasks_assume.json
}

# --- Network ----------------------------------------------------------------

resource "aws_security_group" "task" {
  name        = "${var.name}-task"
  description = "${var.name} task"
  vpc_id      = var.vpc_id
}

resource "aws_vpc_security_group_ingress_rule" "task_from_alb" {
  security_group_id            = aws_security_group.task.id
  description                  = "From the load balancer"
  ip_protocol                  = "tcp"
  from_port                    = 8080
  to_port                      = 8080
  referenced_security_group_id = aws_security_group.alb.id
}

# Vault, ECR, Secrets Manager, CloudWatch Logs and STS. Narrow this to Vault's
# address and your VPC endpoints if you have them.
resource "aws_vpc_security_group_egress_rule" "task_all" {
  security_group_id = aws_security_group.task.id
  description       = "Outbound"
  ip_protocol       = "-1"
  cidr_ipv4         = "0.0.0.0/0"
}

# --- Task and service -------------------------------------------------------

locals {
  vault_proxy_listen = "127.0.0.1:8100"

  vault_proxy_config = <<-EOT
    vault {
      address = "${var.vault_addr}"
    }

    auto_auth {
      method "aws" {
        mount_path = "auth/${var.vault_aws_auth_path}"
        config = {
          type   = "iam"
          role   = "${vault_aws_auth_backend_role.relay.role}"
          region = "${data.aws_region.current.region}"
          %{~if var.vault_iam_server_id_header_value != null~}
          header_value = "${var.vault_iam_server_id_header_value}"
          %{~endif~}
        }
      }
    }

    # Add the proxy's token to every request, so the relay needs none.
    api_proxy {
      use_auto_auth_token = "force"
    }

    listener "tcp" {
      address     = "${local.vault_proxy_listen}"
      tls_disable = true
    }
  EOT

  namespace_env = var.vault_namespace == null ? [] : [{ name = "VAULT_NAMESPACE", value = var.vault_namespace }]

  log_config = {
    logDriver = "awslogs"
    options = {
      awslogs-group         = aws_cloudwatch_log_group.relay.name
      awslogs-region        = data.aws_region.current.region
      awslogs-stream-prefix = "ecs"
    }
  }
}

resource "aws_ecs_cluster" "relay" {
  name = var.name

  setting {
    name  = "containerInsights"
    value = "enabled"
  }
}

resource "aws_ecs_task_definition" "relay" {
  family                   = var.name
  requires_compatibilities = ["FARGATE"]
  network_mode             = "awsvpc"
  cpu                      = 256
  memory                   = 512
  execution_role_arn       = aws_iam_role.execution.arn
  task_role_arn            = aws_iam_role.task.arn

  runtime_platform {
    operating_system_family = "LINUX"
    cpu_architecture        = var.cpu_architecture
  }

  container_definitions = jsonencode([
    {
      name      = "vault-proxy"
      image     = var.vault_image
      essential = true
      # The image's entrypoint is skipped: it only matters for `vault server`.
      # The config is passed in the environment and written to /tmp at start.
      user       = "vault"
      entryPoint = ["/bin/sh", "-c"]
      command    = ["printf '%s' \"$VAULT_PROXY_CONFIG\" > /tmp/proxy.hcl && exec vault proxy -config=/tmp/proxy.hcl"]
      environment = concat([
        { name = "VAULT_PROXY_CONFIG", value = local.vault_proxy_config },
        { name = "SKIP_SETCAP", value = "true" },
      ], local.namespace_env)
      logConfiguration = local.log_config
    },
    {
      name                   = "relay"
      image                  = "${aws_ecr_repository.relay.repository_url}:${var.relay_image_tag}"
      essential              = true
      readonlyRootFilesystem = true
      portMappings = [
        { containerPort = 8080, protocol = "tcp" },
      ]
      environment = concat([
        { name = "VAULT_ADDR", value = "http://${local.vault_proxy_listen}" },
        { name = "GITHUB_APP_MOUNT", value = var.github_app_mount },
        { name = "LISTEN_ADDR", value = ":8080" },
      ], local.namespace_env)
      secrets = [
        { name = "GITHUB_WEBHOOK_SECRET", valueFrom = aws_secretsmanager_secret.webhook_secret.arn },
      ]
      dependsOn = [
        { containerName = "vault-proxy", condition = "START" },
      ]
      logConfiguration = local.log_config
    },
  ])

  depends_on = [aws_secretsmanager_secret_version.webhook_secret]
}

resource "aws_ecs_service" "relay" {
  name            = var.name
  cluster         = aws_ecs_cluster.relay.id
  task_definition = aws_ecs_task_definition.relay.arn
  launch_type     = "FARGATE"
  desired_count   = 1

  # Start the new task before stopping the old one, so no delivery is missed.
  deployment_minimum_healthy_percent = 100
  deployment_maximum_percent         = 200

  deployment_circuit_breaker {
    enable   = true
    rollback = true
  }

  network_configuration {
    subnets          = var.private_subnet_ids
    security_groups  = [aws_security_group.task.id]
    assign_public_ip = false
  }

  load_balancer {
    target_group_arn = aws_lb_target_group.relay.arn
    container_name   = "relay"
    container_port   = 8080
  }

  depends_on = [aws_lb_listener_rule.webhook]
}
