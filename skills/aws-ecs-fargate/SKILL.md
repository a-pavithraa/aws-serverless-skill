---
name: aws-ecs-fargate
description: "Use when writing or reviewing Terraform that deploys a container service to ECS Fargate: task definitions, secrets injected from Secrets Manager, image tags and ECR lifecycle, deployment rollback and alarms, a service behind a load balancer or in a VPC that a platform team owns, why a task does not start, or running more than one task. Not for a new service from a template (creating-aws-projects) or Lambda (terraform-aws-serverless)."
---

# ECS Fargate services in Terraform

This skill covers the application's Terraform root: cluster, task definition, service, ECR repository and log group. It assumes that the VPC, load balancer, target group, IAM roles and secrets may belong to a platform team, and that the application root only references them.

## Reference what the platform team owns

Start with the contract. Ask the platform team for:

- the execution and task role names;
- the secret name and the JSON keys it must hold;
- the VPC, the private subnets and the load balancer's security group;
- the target group, with its type, port and health check path;
- the deployer's grant;
- confirmation that `AWSServiceRoleForECS` exists in the account, or a one-time `aws iam create-service-linked-role --aws-service-name ecs.amazonaws.com`. ECS creates it only when the caller holds `iam:CreateServiceLinkedRole`, which a deployer's grant usually does not. Without it, the first apply creates the cluster and then fails on the service (observed 2026-11-02, `NoSuchEntity` on a read-only check);
- the platform team's SNS topic for alarms. Create no topic in the application root. A second topic needs its own subscriptions, and an alarm nobody receives does nothing.

Look up each item with a data source, and check it at plan time. Then a wrong ID fails the plan before anything changes, instead of failing a task at runtime.

```hcl
data "aws_iam_role" "execution" { name = local.execution_role_name } # plan fails if the role is missing

# Exists only for its postcondition, which tflint cannot see.
# tflint-ignore: terraform_unused_declarations
data "aws_subnet" "private" {
  for_each = toset(var.private_subnet_ids)
  id       = each.value
  lifecycle {
    postcondition {
      condition     = self.vpc_id == var.vpc_id
      error_message = "Subnet ${each.value} is not in ${var.vpc_id}."
    }
  }
}
```

- **Target group.** ECS registers the tasks through its service-linked role, so the deployer needs no Elastic Load Balancing permissions. Take the target group ARN as a variable, and make the `load_balancer` block dynamic, so the service can run before the target group exists. Ask for target type `ip` (Fargate accepts no other), a health check on the liveness path only, and a deregistration delay equal to the container's `stopTimeout`. An aggregate health endpoint such as `/actuator/health` turns an outage of one secondary dependency into every task marked unhealthy and the load balancer sending no traffic at all. The default deregistration delay of 300 seconds only slows every deployment.
- **Behind the load balancer.** TLS ends at the load balancer, and the task sees plain HTTP. The framework must honour `X-Forwarded-Proto` (Spring: `server.forward-headers-strategy=framework`), or the OIDC `redirect_uri` is `http` and the provider rejects it, and the session cookie must still be `Secure`. The health check path is public through the load balancer, so it shows no component detail.
- **Security groups.** Allow the container port in only from the load balancer's security group. Without VPC endpoints, the task needs outbound 443 to reach ECR, Secrets Manager and CloudWatch Logs. Some NAT instances accept traffic only from one source security group. A task without that group fails with "connection issue between the task and AWS Secrets Manager". That reads like an IAM problem, but it is the network: check egress first. If a platform team routes S3 through a gateway endpoint, its endpoint policy must allow `arn:aws:s3:::prod-<region>-starport-layer-bucket/*`, or image layer pulls fail.
- **The deployer's grant.** Write down each AWS action the root needs, next to the root, and update it in the same change that adds a resource type. A platform team grants permissions from that list. The grant must include `iam:GetRole` on the execution and task roles (the `data "aws_iam_role"` lookup fails the plan without it) and `iam:PassRole` on those two ARNs, with the condition `iam:PassedToService = ecs-tasks.amazonaws.com`, so the deployer cannot pass them to any other service. "Needs no IAM" means it creates no IAM resource, not that it needs no IAM action.
- **A missing grant for one resource type gives a partial apply.** An apply that includes alarms fails on them with `AccessDenied` after the log groups and metric filters are already created. Ask for `cloudwatch:PutMetricAlarm` and `events:PutRule` with the first grant. If the root must ship before that grant lands, put every alarm and event rule behind one variable (`create_monitoring`, default `true`), set it to `false` only in that environment's tfvars with a comment naming the pending grant request, and remove the override in the change that follows the grant. With monitoring off, the service has no rollback alarm and the harness's alarm checks fail, which is the point: the gap stays visible.

> *Sources: [Service-linked role for ECS](https://docs.aws.amazon.com/AmazonECS/latest/developerguide/using-service-linked-roles.html) · verified 2026-11-29; [`iam:PassedToService`](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_iam-condition-keys.html) · verified 2026-11-29*

## Secrets

```hcl
secrets = [for name, key in local.secret_keys : {
  name      = name
  valueFrom = "${data.aws_secretsmanager_secret.app.arn}:${key}::" # <arn>:<json-key>:<version-stage>:<version-id>
}]
```

- One secret holding a JSON object, with one key for each variable. Keep the trailing `::`. Empty fields mean `AWSCURRENT`.
- The **execution role** reads the secret, not the task role. Its policy resource ends in `-??????`, the random suffix that Secrets Manager adds to the ARN. A platform team often writes `secret:<name>/*` instead, which matches nothing, and the task stops with `ResourceInitializationError`. Do not accept `Resource = "*"` as the fix: the deployer can pass this role, so every deploy could then read every secret in the account. To scope it, replace `AmazonECSTaskExecutionRolePolicy` with an inline policy rather than adding one beside it, because attaching both leaves the managed policy's `*` in force. The inline policy must then also carry what the managed one gave: `ecr:GetAuthorizationToken` (resource `*`), `ecr:BatchCheckLayerAvailability`, `ecr:BatchGetImage` and `ecr:GetDownloadUrlForLayer` on the repository, and `logs:CreateLogStream` and `logs:PutLogEvents` on the log group. Without them the task cannot pull its image or write logs. The `ecs-web` template's execution role in `creating-aws-projects` is a worked example.
- Set values with the CLI or the console, never through a Terraform resource. Terraform looks up the secret only by name or ARN. `put-secret-value` replaces the whole JSON object, so write every key at once, from a file you then delete. Output the required key list from Terraform (`keys(local.secret_keys)`), and check the stored keys by name without printing values.
- Put secret values only in `secrets`. Anyone with `ecs:DescribeTaskDefinition` can read `environment` values.
- **A rotated or updated secret does not reach running tasks.** Run a new deployment (`aws ecs update-service --force-new-deployment`) after every rotation, and put that step in the rotation runbook.
- A missing key, or a secret that the execution role cannot read, stops the task before the container starts. Only the task's stopped reason shows the cause. When you add a key to the task definition, put the value in the secret before you deploy.

> *Source: [ECS secrets from Secrets Manager](https://docs.aws.amazon.com/AmazonECS/latest/developerguide/secrets-envvar-secrets-manager.html) · verified 2026-11-15*

## Images

- Tag each image with the commit SHA, in an `IMMUTABLE` repository, and pass the tag in as a variable whose validation rejects `latest`.
- ECS resolves the tag to a digest when it deploys (`versionConsistency`, on by default), and every later task in that deployment starts from that digest. A replacement task, a scale-out or a rollback therefore needs that exact image to still exist.
- **The lifecycle policy must not expire an image that a service still runs.** `imageCountMoreThan N` with `tagStatus = "any"` on a repository that several environments share lets frequent dev pushes, and throwaway builds, delete the image that production runs. Expire untagged images, and expire release images by age or by a tag prefix per environment. Or give each account its own repository, and copy the image to it on promotion.
- Build once, and deploy that digest to every environment.
- `cpu_architecture` must match the image. `spring-boot:build-image` on an x86 machine produces an X86_64 image, and an `ARM64` task definition then never starts.
- **The first deploy of an environment is the one legitimate `-target`.** The service cannot plan without an image tag, and the image cannot be pushed without the repository. Apply the repository, its lifecycle policy and the log group first, push the image, then apply the whole root. Make the prod plan job fail when the repository output is still unknown, so this bootstrap cannot run against prod by accident. After the repository exists, every apply runs without `-target`.

> *Source: [ECS rolling deployments](https://docs.aws.amazon.com/AmazonECS/latest/developerguide/deployment-type-ecs.html) · verified 2026-11-15*

## Deployments

```hcl
deployment_minimum_healthy_percent = 100
deployment_maximum_percent         = 200

deployment_circuit_breaker {
  enable   = true
  rollback = true
}

alarms {
  enable      = true
  rollback    = true
  alarm_names = [aws_cloudwatch_metric_alarm.target_5xx.alarm_name]
}
```

- The circuit breaker sees only tasks that do not reach RUNNING or that fail health checks. A release that starts and then answers 5xx passes it. The `alarms` block fails the deployment and rolls it back when a named alarm goes to ALARM after the deployment.
- If an alarm is already in ALARM when a deployment starts, ECS does not watch alarms for that deployment. Offer a `deploy_alarm_rollback` variable so one apply can ship a fix while the alarm fires, and put it back in the same change.
- An `alarms` block needs the alarms to exist, which needs `cloudwatch:PutMetricAlarm` in the deployer's grant.
- `health_check_grace_period_seconds` covers slow starts (JVM start, migrations). Set it from a measured start time. ECS rejects it on a service with no `load_balancer` block, so when that block is dynamic, make the grace period `null` in the same condition.
- **Blue/green, linear and canary are built into the `ECS` controller** (`deployment_configuration { strategy = "LINEAR" | "CANARY" | "BLUE_GREEN", bake_time_in_minutes }`, provider 6.x). `CODE_DEPLOY` is the older route. All three need a second target group and listener rules, and an infrastructure role that lets ECS edit them (`load_balancer.advanced_configuration`). On a load balancer a platform team owns, that is a second request to them; `ROLLING` with the circuit breaker and an `alarms` block needs nothing new. A `strategy` without `bake_time_in_minutes` or alarms leaves no window in which a rollback can happen.
- **Action Logs** (cluster-level opt-in, delivered as CloudWatch vended logs) record each step ECS takes during a deployment, with the failure reason. Turn them on before you try to explain a deployment that rolled back for no visible reason; `describe-services` events alone do not say why.
- With `wait_for_steady_state = false`, the apply succeeds as soon as ECS accepts the new task definition. If the circuit breaker then rolls back, the apply still showed success, and the old revision is running. After the apply, run `aws ecs wait services-stable`, then check that the service's primary deployment has `rolloutState = COMPLETED` on the new task definition. With `true`, a task that stops at once, for example because a secret key is missing, makes the apply wait until its timeout.
- **An infra-only change must not replace the task.** Every new task definition revision replaces the running task, and with one task that interrupts every user. When a pipeline builds the image from the same commit range, compare the running tag (`terraform output -raw image`) with `HEAD` on the paths that go into the image (`git diff --name-only <tag> HEAD -- <application source paths>`), and reuse the running tag when nothing changed.

> *Sources: [Circuit breaker](https://docs.aws.amazon.com/AmazonECS/latest/developerguide/deployment-circuit-breaker.html) · verified 2026-11-15; [Alarm-based rollback](https://docs.aws.amazon.com/AmazonECS/latest/developerguide/deployment-alarm-failure.html) · verified 2026-11-15; [`aws_ecs_service` `deployment_configuration`](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/ecs_service) · verified 2026-11-29; [Action Logs](https://docs.aws.amazon.com/AmazonECS/latest/developerguide/action-logs.html) · verified 2026-11-29*

## Logs and alarms

- Create `/ecs/<service>` in Terraform with `retention_in_days`, and leave out `awslogs-create-group`. Then the execution role needs no `logs:CreateLogGroup`, and the logs expire.
- Alarm, with an SNS topic that someone receives, on:
  - `HTTPCode_Target_5XX_Count`, with both the `TargetGroup` and `LoadBalancer` dimensions. On a shared load balancer, the metric with only the `LoadBalancer` dimension counts other teams' errors. A fixed count is too loud at busy times and blind at quiet ones; alarm on the share instead, `IF(requests >= 20, 100 * errors / requests, 0)` over 3 of 3 minutes, with the request floor so one error in a quiet minute does not page. Take numerator and denominator from the same target-group scope. `HTTPCode_ELB_5XX_Count` exists only per load balancer, and mixing scopes lets the share pass 100 %;
  - `HealthyHostCount` below the desired count for the target group. `RunningTaskCount` exists only with Container Insights;
  - the DLQ depth of every queue the service consumes;
  - tasks stopped by the load balancer. An EventBridge rule on `ECS Task State Change` with `lastStatus = STOPPED` and `stoppedReason` prefix `Task failed ELB health checks` catches a task that started and then failed its health checks. A crashed container shows `Essential container in task exited`, and a normal deployment shows `Scaling activity initiated by`. Check the pattern with `aws events test-event-pattern` against all three before you rely on it.
- A metric math sum such as `m1 + m2` needs no `FILL()` to keep an alarm alive. Missing values count as 0 in `+ - * /`.
- The `awslogs` driver has defaulted to `non-blocking` mode with a 10 MB buffer since 2025-06-25. When the buffer is full, log lines are lost. Set `mode` on purpose.
- For metrics, traces and log routing beyond this, including whether to add a sidecar (CloudWatch agent, OpenTelemetry collector, FireLens), how to wire it, and sending telemetry to Grafana or another OTLP backend, read [`references/observability.md`](references/observability.md). Most services need no sidecar.

> *Sources: [ECS stopped reasons](https://repost.aws/knowledge-center/ecs-run-task-cluster) · verified 2026-11-28; [Metric math](https://docs.aws.amazon.com/AmazonCloudWatch/latest/monitoring/using-metric-math.html) · verified 2026-11-28*

## When a task does not start

```bash
aws ecs list-tasks --cluster <cluster> --desired-status STOPPED
aws ecs describe-tasks --cluster <cluster> --tasks <arn> --query "tasks[].[stoppedReason,containers[].reason]"
```

| Stopped reason | Cause |
| --- | --- |
| `ResourceInitializationError` naming Secrets Manager | A missing key or value, no `GetSecretValue` on the execution role, or no route to Secrets Manager |
| `CannotPullContainerError` | The tag or digest is not in ECR (check the lifecycle policy), or no route to ECR |
| Running, then deregistered | The target group health check fails. Read the container log for the startup error, and check the health check path and the grace period |

A task that runs but misbehaves: `enable_execute_command = true` on the service, `ecs:ExecuteCommand` for the person, and `ssmmessages:CreateControlChannel`, `CreateDataChannel`, `OpenControlChannel`, `OpenDataChannel` on the **task** role. The grant is often missing from a platform team's task role, so ask for it before the day you need it.

## When the deployed application is slow to load

- **An ALB does not compress responses.** Turn compression on in the application (Spring Boot: `server.compression.enabled = true`), or put CloudFront in front.
- **CloudFront compresses only cached responses.** A cache policy with caching disabled (TTL 0) passes responses through uncompressed. Cache the hashed static assets, and send `/api/*` through a no-cache behaviour.

> *Sources: [CloudFront compression](https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/ServingCompressedFiles.html) · verified 2026-11-28; [CloudFront compression troubleshooting](https://repost.aws/knowledge-center/cloudfront-troubleshoot-compressed-files) · verified 2026-11-28*

## Before `desired_count` goes above 1

Check each item. Each one breaks quietly when a second task starts:

1. **Sessions in memory.** Users are signed out at random. Move sessions to a shared store. ALB stickiness is a stopgap: use `app_cookie` on the application's session cookie, not `lb_cookie`, whose fixed lifetime can end while the session is still alive.
2. **Scheduled jobs with no lock.** Each task runs each job. Add a lock (for example ShedLock, or a database advisory lock), or move the job to a scheduled task.
3. **Sidecar databases or caches.** Each task gets its own copy, and the data splits between them.
4. **Queue consumers.** These are fine with several tasks when processing is idempotent.
5. **Caches that pace calls against an account-wide quota.** Amazon Connect and other APIs throttle per account and region, not per task. A per-task cache that keeps one task under the limit lets two tasks exceed it. Pace in one place (a lock or a shared cache) before the second task.

With one task, the service runs in one Availability Zone at a time, and every deployment replaces it.

## Review checklist

Report each item as PASS, FAIL or NOT APPLICABLE:

1. Platform-owned inputs are data sources with checks, and the root creates nothing that the platform team owns.
2. Secrets use `valueFrom` with a JSON key, the values are set outside Terraform, and the rotation runbook includes a new deployment.
3. Image tags are immutable and are not `latest`, and the lifecycle policy cannot expire an image that any environment runs.
4. Circuit breaker with rollback, an `alarms` block on a user-facing alarm, and a post-apply check that the new revision completed.
5. The log group is created in Terraform with retention, and the `awslogs` `mode` is set on purpose. Alarms use target-group dimensions and notify someone.
6. Each sidecar is justified by `references/observability.md` (step 5 or 6, or a backend other than CloudWatch), and is non-essential with its own memory and logs. The rollback alarm stays in CloudWatch. Traces of regulated data are redacted.
7. The task security group allows ingress only from the load balancer's group.
8. If `desired_count` can be above 1, the five items above are handled.
9. The provider sets `allowed_account_ids`, and each environment has its own state key.
10. Builds and applies run in CI from a reviewed plan, with an OIDC role (`terraform-aws`), not from a laptop.
