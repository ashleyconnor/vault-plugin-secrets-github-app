# Terraform examples: webhook relay

`github-app-webhook-relay` revokes a workflow run's tokens when the run completes, as a backstop for jobs that die before their revoke step (see [Run the webhook relay](../../docs/ADVANCED.md#run-the-webhook-relay-backstop)). These examples deploy it with Terraform.

| Directory                  | Deploys to                                                         | Costs at webhook volumes |
| -------------------------- | ------------------------------------------------------------------ | ------------------------ |
| [`aws-lambda`](aws-lambda) | Two AWS Lambda functions and an SQS queue. Start here.             | Close to nothing         |
| [`aws-ecs`](aws-ecs)       | The server relay on ECS Fargate behind an HTTPS load balancer.     | About $25–30 a month     |

Each example keeps the Vault and GitHub parts in their own files, so you can lift them into another platform:

| File        | What it creates                                                                                          |
| ----------- | -------------------------------------------------------------------------------------------------------- |
| `vault.tf`  | The relay's revoke-only policy, and a Vault AWS auth role it logs in with (no long-lived Vault token).    |
| `github.tf` | The webhook secret and a `workflow_run` webhook on the organization or on chosen repositories.           |

## AWS Lambda

```mermaid
flowchart LR
  GH[GitHub<br/>workflow_run webhook] -->|HTTPS function URL /webhook| R[receiver Lambda]
  R -->|run_id, run_attempt| Q[[SQS queue]]
  Q --> W[worker Lambda]
  Q -.->|after max_receive_count failures| DLQ[[dead-letter queue]]
  W -->|127.0.0.1:8200<br/>no token| X[Vault Lambda extension]
  X -->|AWS IAM login + token| Vault[(Vault<br/>github-app/runs/+/revoke)]
```

The **receiver** checks the webhook signature and puts each completed run on a queue. It holds no Vault access. The **worker** reads the queue and revokes the run. HashiCorp's [Vault Lambda extension](https://developer.hashicorp.com/vault/docs/deploy/aws/lambda-extension) logs in with the worker's IAM role and adds the token to its requests, so the worker can only call `github-app/runs/+/revoke`.

A failed revoke stays on the queue. The worker gets it again 2 minutes later (`visibility_timeout_seconds`), up to 5 tries (`max_receive_count`), then SQS moves it to the dead-letter queue. If the receiver can't queue a run, it answers GitHub 502, so the delivery shows as failed under **Recent Deliveries** and you can redeliver it by hand.

```mermaid
sequenceDiagram
    participant GH as GitHub
    participant R as receiver Lambda<br/>(function URL)
    participant Q as SQS queue
    participant W as worker Lambda
    participant X as Vault Lambda extension
    participant V as Vault github-app plugin
    participant DLQ as dead-letter queue

    GH->>R: POST /webhook, workflow_run completed
    Note over R: verify X-Hub-Signature-256 with the<br/>secret read from Secrets Manager at start
    alt queued
        R->>Q: SendMessage run_id, run_attempt
        R-->>GH: 202
    else SQS error
        R-->>GH: 502, redeliver by hand
    end
    Q->>W: one message per invocation
    W->>X: write github-app/runs/#lt;run_id#gt;/revoke<br/>on 127.0.0.1:8200, no token
    Note over X: logged in to Vault with the<br/>worker's IAM role (AWS auth)
    X->>V: the same request, with the Vault token
    V->>GH: DELETE /installation/token for each of the run's tokens
    alt revoked
        V-->>W: revoked: count
        Note over Q,W: message deleted
    else Vault or GitHub failed
        W-->>Q: report the message as failed
        Note over Q: visible again after 120 s
        Q->>W: retried, up to max_receive_count (5) tries
        Q->>DLQ: after the last failed try
    end
```

Both functions run the same binary, `cmd/github-app-webhook-relay-lambda`.

### Before you start

- The github-app secrets engine is mounted in Vault (the [tutorial](../../docs/TUTORIAL.md)).
- Vault is reachable from the internet, or from wherever the worker runs. The example runs the worker outside a VPC; add `vpc_config` to it if Vault is private.
- Vault's own AWS credentials can call `iam:GetRole` on the worker role, so the AWS auth method can check logins.
- Credentials for the providers: AWS as usual, `VAULT_ADDR` and `VAULT_TOKEN` for Vault, and `GITHUB_TOKEN` for GitHub with `admin:org_hook` (organization webhook) or `admin:repo_hook` (repository webhooks).
- Vault Enterprise namespaces aren't set up by this example: the extension logs in to the root namespace.

### Deploy

From the repository root, build the function binary (`bin/lambda/bootstrap`, arm64; `make lambda LAMBDA_ARCH=amd64` for x86_64 with `architecture = "x86_64"`):

```bash
make lambda
cd examples/terraform/aws-lambda
cp terraform.tfvars.example terraform.tfvars   # then edit it
terraform init
terraform apply
```

GitHub sends a `ping` to the new webhook. Check it under the organization's or repository's **Settings → Webhooks → Recent Deliveries**: it should show 200.

To update the relay, run `make lambda` again and `terraform apply`.

### Check it

Run a workflow that gets a token from Vault, then watch the worker:

```bash
aws logs tail /aws/lambda/github-app-webhook-relay-worker --follow
```

A completed run logs `run revoked` with its `run_id` and how many tokens were revoked. `vault read github-app/runs/<run_id>` then shows `closed_through_attempt`.

Alarm on the dead-letter queue (`terraform output dead_letter_queue_url`): a message there is a run whose tokens weren't revoked early. They still expire within the hour. To revoke one by hand, `vault write github-app/runs/<run_id>/revoke`.

## AWS ECS Fargate

Runs the server relay, `cmd/github-app-webhook-relay`, as one always-on task. It retries a failed revoke itself, in memory, so it needs no queue.

```mermaid
flowchart LR
  GH[GitHub<br/>workflow_run webhook] -->|HTTPS /webhook| ALB[Application Load Balancer]
  ALB -->|HTTP :8080| Relay[relay container]
  Relay -->|127.0.0.1:8100<br/>no token| Proxy[Vault Proxy sidecar]
  Proxy -->|AWS IAM login + token| Vault[(Vault<br/>github-app/runs/+/revoke)]
```

The Vault Proxy sidecar logs in to Vault with the task's IAM role through Vault's AWS auth method, keeps the token renewed, and adds it to the relay's requests. The relay's token can only call `github-app/runs/+/revoke`.

The load balancer accepts HTTPS only from GitHub's webhook IP ranges, and forwards only `POST /webhook`.

### Before you start

- The github-app secrets engine is mounted in Vault (the [tutorial](../../docs/TUTORIAL.md)).
- A VPC with public subnets for the load balancer, and private subnets that can reach Vault, ECR, Secrets Manager, CloudWatch Logs and STS.
- An ACM certificate for the relay's hostname.
- Vault's own AWS credentials can call `iam:GetRole` on the task role, so the AWS auth method can check logins.
- Credentials for the three providers: AWS as usual, `VAULT_ADDR` and `VAULT_TOKEN` for Vault, and `GITHUB_TOKEN` for GitHub with `admin:org_hook` (organization webhook) or `admin:repo_hook` (repository webhooks).

### Deploy

```bash
cd examples/terraform/aws-ecs
cp terraform.tfvars.example terraform.tfvars   # then edit it
terraform init
```

Create the image repository first, then build and push the relay image to it from the repository root:

```bash
terraform apply -target=aws_ecr_repository.relay
REPO=$(terraform output -raw ecr_repository_url)
aws ecr get-login-password | docker login --username AWS --password-stdin "${REPO%%/*}"
cd ../../..
docker build -f examples/terraform/relay.Dockerfile --platform linux/arm64 \
  --build-arg VERSION=v0.0.1 -t "$REPO:v0.0.1" .
docker push "$REPO:v0.0.1"
cd examples/terraform/aws-ecs
```

The tag must match `relay_image_tag` (default `v0.0.1`) and the platform must match `cpu_architecture` (default `ARM64`). The repository is immutable: push a new tag for each release.

Then create everything else:

```bash
terraform apply
```

GitHub sends a `ping` to the new webhook. Check it under the organization's or repository's **Settings → Webhooks → Recent Deliveries**: it should show 200.

### Check it

Run a workflow that gets a token from Vault, then look at the relay's logs:

```bash
aws logs tail "$(terraform output -raw log_group)" --follow
```

A completed run logs `run revoked` with its `run_id` and how many tokens were revoked.

The server relay keeps its retry queue in memory. If the task is replaced mid-retry, that run isn't revoked early; its tokens still expire within the hour.

For Vault Enterprise or HCP Vault, set `vault_namespace`.

## Use the GitHub App's webhook instead

One organization webhook covers every repository in that organization. To cover every installation of the App, use the App's own webhook. Terraform's GitHub provider can't manage it, so set it by hand, in either example:

```bash
terraform apply -var create_github_webhook=false
terraform output webhook_url
terraform output -raw webhook_secret
```

In the App's settings, set **Webhook URL** and **Webhook secret** to these, tick **Active**, and under **Permissions & events** subscribe to **Workflow run**.

## Notes

- The webhook secret is in Terraform state and in Secrets Manager. Keep state encrypted with restricted access.
- To rotate the secret, run `terraform apply -replace=random_password.webhook_secret`. This updates GitHub and Secrets Manager. The relay reads the secret when it starts. On Lambda the same apply starts fresh receiver instances. On ECS, restart the task straight after: `aws ecs update-service --cluster github-app-webhook-relay --service github-app-webhook-relay --force-new-deployment`.
- If you already have an AWS auth method in Vault, set `create_vault_aws_auth_backend = false` and `vault_aws_auth_path` to its path. The example adds only a role to it.
