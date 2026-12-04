# Coverage: what each rule checks, where it comes from, how it was proved

Rules live in `scripts/review.py` (`RULES`). A rule exists here only where no tool the caller can run gives the
same answer from a read-only snapshot; the right column says which tool overlaps and how it differs.

Proved on the planted fixture (`tests/fixtures/account-review/sandbox/main.tf`, scored by `score.py` against
`expected.json`): every planted finding found, nothing else, tiers included, as an admin caller and as a role denied
what a real client user is denied. Prowler 5 (`prowlercloud/prowler:latest`, 2026-12-03) ran its overlapping checks on
the same fixture; differences below.

| Rule | Fires when | Source | Overlap and difference |
| --- | --- | --- | --- |
| `LAMBDA_NOT_OBSERVED` | A function with invocations has no alarm on `Errors` (directly or inside a metric-math alarm, with its `FunctionName`) whose action reaches a confirmed SNS subscriber or a non-SNS action. An alarm on another metric only (`arv-duration-only`) does not count; nor does one in `INSUFFICIENT_DATA` for 7 days or more while the function ran after it entered that state: its metric or dimensions match nothing | Serverless Lens; `HARNESS_AWS_2` at runtime | Prowler `cloudwatch_alarm_actions_alarm_state_configured` flags an alarm without action (agrees on `arv-alarm-no-action`) but passes an alarm to a topic nobody subscribes to (`arv-dead-topic`). Config `cloudwatch-alarm-resource-check` does not cover Lambda |
| `LAMBDA_ERRORS` | Errors / invocations above 10 % on any day in the window | Trusted Advisor "high error rates" (same threshold) | Trusted Advisor needs Business support; Powerpipe `aws_thrifty` `lambda_function_high_error_rate` uses the same 10 % |
| `LAMBDA_THROTTLES` | Any throttled invocation | Serverless Lens PERF | — |
| `LAMBDA_TIMEOUT_PRESSURE` | Longest daily maximum duration ≥ 80 % of the timeout | Trusted Advisor "excessive timeouts" (which counts timeouts instead) | Powerpipe `lambda_function_excessive_timeout` compares average duration |
| `LAMBDA_RUNTIME` | Runtime deprecated, or deprecating within 180 days, per `references/lambda-runtimes.json` | AWS runtime support policy; Security Hub Lambda.2; Trusted Advisor 180-day notice | Prowler `awslambda_function_using_supported_runtimes` passed `python3.9` (deprecated 2025-12-15): its obsolete list lags the AWS table |
| `LAMBDA_ASYNC_FAILURE` | Invoked asynchronously (EventBridge, Scheduler, S3, SNS or another async principal) with no DLQ and no on-failure destination | AWS Config `lambda-dlq-check`; awslabs/serverless-rules | Prowler `awslambda_function_no_dead_letter_queue` failed all 10 fixture functions: it ignores on-failure destinations and invocation type, so queue-triggered and destination-backed functions are false positives |
| `LAMBDA_TRACING` | Tracing mode not `Active` | awslabs/serverless-rules "Lambda Tracing" | — |
| `LOG_RETENTION` | A log group never expires | awslabs/serverless-rules; `HARNESS_AWS_1` at runtime | Prowler `cloudwatch_log_group_retention_policy_specific_days_enabled` is the opposite policy: it fails retention under 365 days and passes "never expires" (compliance, not cost) |
| `SQS_DLQ` | A queue that is not a DLQ has no redrive policy | AWS Config `sqs-queue-dlq-check`; awslabs/serverless-rules | No Prowler check |
| `DLQ_NOT_OBSERVED` | A queue used as a DLQ or on-failure destination has no alarm reaching anyone | `HARNESS_AWS_4` at runtime | None found in Prowler, Config or Security Hub |
| `DLQ_HAS_MESSAGES` | A DLQ holds messages now | — | — |
| `SQS_MESSAGE_AGE` | Oldest message passed half the retention period on some day | — | — |
| `ECS_NOT_OBSERVED` | A running service has no alarm with its `ServiceName` reaching anyone | `HARNESS_AWS_5` at runtime | — |
| `ECS_UNSTABLE` | Running below desired count, or a failed deployment | — | — |
| `ECS_NO_LOGS` | A running service's task definition has a container without `logConfiguration` | Security Hub ECS.9; Config `ecs-task-definition-log-configuration` | Prowler `ecs_task_definitions_logging_enabled` (not repeated in the Security tab). The collector keeps only container names and log drivers: environment variables and commands may hold secrets |
| `ECS_INSIGHTS` | Cluster with running services and Container Insights off | Security Hub ECS.12; Config `ecs-container-insights-enabled` | Prowler `ecs_cluster_container_insights_enabled` agrees |
| `S3_LIFECYCLE` | Bucket in the region without a lifecycle configuration | Security Hub S3.13; Config `s3-lifecycle-policy-check` | Prowler `s3_bucket_lifecycle_enabled` agrees |
| `ALARM_TOPIC_UNVERIFIED` | An alarm notifies a topic whose subscriptions the caller may not list | — | — |
| `LAMBDA_PC_UNUSED` | Provisioned concurrency on an alias or version whose busiest day (daily maximum of `ProvisionedConcurrencyUtilization`) stayed under 20 % | Lambda pricing: billed per GB-second whether used | Not in Cost Optimization Hub or Prowler. An idle function's IDLE detail adds its provisioned cost instead |
| `ELB_NO_HEALTHY_TARGET` | An ALB or NLB with traffic whose registered targets are all unhealthy (Lambda targets without health checks count as healthy): an incident | — | Prowler checks listener security, not targets |
| `ELB_NO_TARGETS` | An ALB or NLB with no target registered in any target group: tier 5 with its hourly cost. It answers internet scanners with 503s, so it has traffic and is not IDLE, but nothing is there to fail; the client account had two such dev balancers that first counted as tier 1 | — | — |
| `IDLE` | Function: no invocations; queue: nothing sent and empty; service: desired and running 0; cluster: no running service; log group: its function is gone; load balancer: no `ProcessedBytes` and no stack (not `RequestCount`, which skips requests rejected before a target is chosen: the planted `arv-lb-empty`, answering 503 to every request, had none and was first called idle; NLB idle is not proved live); instance: stopped 30 days or more (its volumes are billed); EBS volume: not attached; Elastic IP: not associated. And no edge (trigger, consumer, DLQ, destination, subscription, notification), no stack | — | Compute Optimizer idle covers ECS on Fargate, not Lambda or SQS, and needs access the client may not give |

## Why not run Powerpipe or Prowler instead

- They query live AWS when they run; the report must come from one recorded snapshot to be reproducible and to say,
  per call, what the caller could not see.
- Powerpipe and Steampipe do not run natively on Windows (Linux and macOS; Windows through WSL or Docker).
- Their overlapping checks either agree (lifecycle, Container Insights), follow a different policy (log retention), or
  lag AWS (runtimes). Each such rule here is a few lines over data already collected.
- They have no rule for what matters most in an unkempt account: whether an alarm reaches a person, whether a DLQ is
  watched, which resource is idle given its triggers, and who owns it.

Run Prowler alongside for security checks (public access, secrets in variables, encryption): this skill does not
cover security. `review.py --prowler` reads its `json-ocsf` output for the same account (another account's output is
refused) and shows the failed checks of the snapshot's region in the Security tab, minus the checks above that this
review answers with its own rule. They are not baselined here; mute them in Prowler.

## Cost

No rule: the Cost tab shows what AWS already computes, plus one estimate.

- **Spend by service** in the region for the last three full months, from Cost Explorer `GetCostAndUsage`, only with
  `collect.py --cost`: AWS bills $0.01 per request (one per region), so the owner opts in.
- **Savings** from Cost Optimization Hub `ListRecommendations` (free). It aggregates Compute Optimizer rightsizing,
  idle detection and Graviton moves, and covers EC2, EBS and NAT gateways this review does not. An account that never
  enrolled is refused with `AccessDenied`, so the collector first reads `ListEnrollmentStatuses` and the report says
  "not enrolled" instead of "denied". Enrolling is a change to the account: the owner decides.
- **Log storage**: `storedBytes` at $0.03 per GB-month (the us-east-1 price), for groups that never expire. An
  estimate, labelled so; ingestion is billed separately.

## Recency

A failure (error rate, throttles, a queue behind, DLQ messages, an unstable service, a load balancer with no healthy
target) counts as ongoing when it was last seen within 7 days of the snapshot. Only ongoing failures reach tier 1 and
the headline; older ones are tier 2 when no alarm would tell anyone of the next one, and their detail says how many days
before the snapshot they were last seen. The client account that prompted this had three functions under "failing
right now", two of which last failed 78 and 88 days earlier.

## Agent notes

`--evidence` writes, for the three worst workloads, the dated findings (IDs, failure days, last seen, owner and its
source), the links in words, why the resources were grouped, and what the caller cannot see. The agent writes
`notes.json`; `--notes` renders each note labelled with its author, after refusing any that cites an ID not in the
snapshot, has a command other than one read-only `aws` call (`describe`, `get`, `list`, `lookup`, `filter-log-events`,
`batch-get`, `search`; no pipes or redirects), or a field over 900 characters. The same snapshot and notes give the
same bytes; the notes themselves are the model's and are not reproducible from the snapshot.

## Linked findings

A workload whose queue fell behind (`SQS_MESSAGE_AGE`) on the same days the function it triggers failed
(`LAMBDA_ERRORS`, `LAMBDA_THROTTLES`) gets one note: check the consumer first, with both findings as evidence. It
states a coincidence to test, not a root cause. Proved by `ObservabilityTest` on the fixture with the queue's age
raised; the sandbox does not plant it.

## Not covered

JSON log format (Lambda `LoggingConfig`): a function on `Text` may still write JSON through its own logger
(Powertools), and telling them apart needs reading log events, which may hold personal data. API Gateway (stages,
logging, throttling), DynamoDB, Step Functions, EventBridge rule health, EC2, RDS, IAM, KMS,
cost per resource, S3 reads, and composite alarms (an alarm on a function counted only through a composite alarm is
not seen). Alarms on a load balancer target group do not count for `ECS_NOT_OBSERVED`.
