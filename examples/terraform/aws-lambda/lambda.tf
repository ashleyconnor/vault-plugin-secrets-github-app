# Two functions joined by an SQS queue:
#
#   receiver  behind a public function URL. Checks the webhook signature and
#             queues each completed run. Answers GitHub within milliseconds.
#   worker    reads the queue and revokes each run in Vault. A failed revoke
#             stays on the queue: SQS retries it (max_receive_count times,
#             visibility_timeout apart) and then moves it to the dead-letter queue.

locals {
  # HashiCorp publishes the Vault Lambda extension from this account.
  vault_extension_layer = format(
    "arn:aws:lambda:%s:634166935893:layer:%s:%d",
    var.aws_region,
    var.architecture == "arm64" ? "vault-lambda-extension-arm64" : "vault-lambda-extension",
    var.vault_lambda_extension_version,
  )
}

data "archive_file" "relay" {
  type        = "zip"
  source_file = var.bootstrap_path
  output_path = "${path.module}/.terraform/relay-lambda.zip"
}

# --- Secret and queues ------------------------------------------------------

resource "aws_secretsmanager_secret" "webhook_secret" {
  name_prefix = "${var.name}-webhook-secret-"
  description = "GitHub webhook secret for ${var.name}"
}

resource "aws_secretsmanager_secret_version" "webhook_secret" {
  secret_id     = aws_secretsmanager_secret.webhook_secret.id
  secret_string = random_password.webhook_secret.result
}

resource "aws_sqs_queue" "dlq" {
  name                      = "${var.name}-dlq"
  message_retention_seconds = 1209600 # 14 days
  sqs_managed_sse_enabled   = true
}

resource "aws_sqs_queue" "runs" {
  name                       = "${var.name}-runs"
  visibility_timeout_seconds = 120 # time between retries; must be at least the worker timeout
  message_retention_seconds  = 3600
  sqs_managed_sse_enabled    = true

  redrive_policy = jsonencode({
    deadLetterTargetArn = aws_sqs_queue.dlq.arn
    maxReceiveCount     = var.max_receive_count
  })
}

# --- IAM --------------------------------------------------------------------

data "aws_iam_policy_document" "lambda_assume" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["lambda.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "receiver" {
  name               = "${var.name}-receiver"
  assume_role_policy = data.aws_iam_policy_document.lambda_assume.json
}

data "aws_iam_policy_document" "receiver" {
  statement {
    actions   = ["secretsmanager:GetSecretValue"]
    resources = [aws_secretsmanager_secret.webhook_secret.arn]
  }
  statement {
    actions   = ["sqs:SendMessage"]
    resources = [aws_sqs_queue.runs.arn]
  }
  statement {
    actions   = ["logs:CreateLogStream", "logs:PutLogEvents"]
    resources = ["${aws_cloudwatch_log_group.receiver.arn}:*"]
  }
}

resource "aws_iam_role_policy" "receiver" {
  name   = "receiver"
  role   = aws_iam_role.receiver.id
  policy = data.aws_iam_policy_document.receiver.json
}

# Vault's AWS auth method binds to this role. It also reads the queue.
resource "aws_iam_role" "worker" {
  name               = "${var.name}-worker"
  assume_role_policy = data.aws_iam_policy_document.lambda_assume.json
}

data "aws_iam_policy_document" "worker" {
  statement {
    actions   = ["sqs:ReceiveMessage", "sqs:DeleteMessage", "sqs:GetQueueAttributes", "sqs:ChangeMessageVisibility"]
    resources = [aws_sqs_queue.runs.arn]
  }
  statement {
    actions   = ["logs:CreateLogStream", "logs:PutLogEvents"]
    resources = ["${aws_cloudwatch_log_group.worker.arn}:*"]
  }
}

resource "aws_iam_role_policy" "worker" {
  name   = "worker"
  role   = aws_iam_role.worker.id
  policy = data.aws_iam_policy_document.worker.json
}

# --- Receiver ---------------------------------------------------------------

resource "aws_cloudwatch_log_group" "receiver" {
  name              = "/aws/lambda/${var.name}-receiver"
  retention_in_days = var.log_retention_days
}

resource "aws_lambda_function" "receiver" {
  function_name    = "${var.name}-receiver"
  role             = aws_iam_role.receiver.arn
  runtime          = "provided.al2023"
  handler          = "bootstrap"
  architectures    = [var.architecture]
  filename         = data.archive_file.relay.output_path
  source_code_hash = data.archive_file.relay.output_base64sha256
  memory_size      = 128
  timeout          = 8 # GitHub gives up on a delivery after 10 s

  environment {
    variables = {
      RELAY_LAMBDA_MODE         = "receiver"
      GITHUB_WEBHOOK_SECRET_ARN = aws_secretsmanager_secret.webhook_secret.arn
      RELAY_QUEUE_URL           = aws_sqs_queue.runs.url
      # Changes when the secret is rotated, so new instances read the new one.
      WEBHOOK_SECRET_VERSION = aws_secretsmanager_secret_version.webhook_secret.version_id
    }
  }

  logging_config {
    log_format = "Text" # the relay already logs JSON
    log_group  = aws_cloudwatch_log_group.receiver.name
  }

  depends_on = [aws_iam_role_policy.receiver, aws_secretsmanager_secret_version.webhook_secret]
}

# GitHub can't sign requests for AWS IAM, so the URL is public. The webhook
# signature is the authentication: the receiver rejects anything unsigned.
resource "aws_lambda_function_url" "receiver" {
  function_name      = aws_lambda_function.receiver.function_name
  authorization_type = "NONE"
}

resource "aws_lambda_permission" "receiver_url" {
  statement_id           = "FunctionURLAllowPublicAccess"
  action                 = "lambda:InvokeFunctionUrl"
  function_name          = aws_lambda_function.receiver.function_name
  principal              = "*"
  function_url_auth_type = "NONE"
}

resource "aws_lambda_permission" "receiver_invoke" {
  statement_id             = "FunctionURLInvokeAllowPublicAccess"
  action                   = "lambda:InvokeFunction"
  function_name            = aws_lambda_function.receiver.function_name
  principal                = "*"
  invoked_via_function_url = true
}

# --- Worker -----------------------------------------------------------------

resource "aws_cloudwatch_log_group" "worker" {
  name              = "/aws/lambda/${var.name}-worker"
  retention_in_days = var.log_retention_days
}

resource "aws_lambda_function" "worker" {
  function_name    = "${var.name}-worker"
  role             = aws_iam_role.worker.arn
  runtime          = "provided.al2023"
  handler          = "bootstrap"
  architectures    = [var.architecture]
  filename         = data.archive_file.relay.output_path
  source_code_hash = data.archive_file.relay.output_base64sha256
  memory_size      = 256
  timeout          = 20
  layers           = [local.vault_extension_layer]

  environment {
    variables = merge(
      {
        RELAY_LAMBDA_MODE = "worker"
        GITHUB_APP_MOUNT  = var.github_app_mount
        # The relay talks to the extension's local proxy, which logs in to
        # Vault (VLE_VAULT_ADDR) and adds the token to each request.
        VAULT_ADDR          = "http://127.0.0.1:8200"
        VLE_VAULT_ADDR      = var.vault_addr
        VAULT_RUN_MODE      = "proxy"
        VAULT_AUTH_PROVIDER = var.vault_aws_auth_path
        VAULT_AUTH_ROLE     = vault_aws_auth_backend_role.worker.role
      },
      var.vault_iam_server_id_header_value == null ? {} : { VAULT_IAM_SERVER_ID = var.vault_iam_server_id_header_value },
    )
  }

  logging_config {
    log_format = "Text"
    log_group  = aws_cloudwatch_log_group.worker.name
  }

  depends_on = [aws_iam_role_policy.worker]
}

resource "aws_lambda_event_source_mapping" "worker" {
  event_source_arn        = aws_sqs_queue.runs.arn
  function_name           = aws_lambda_function.worker.arn
  batch_size              = 1
  function_response_types = ["ReportBatchItemFailures"]
}
