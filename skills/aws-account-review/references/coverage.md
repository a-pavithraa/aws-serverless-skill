# Coverage: what each rule checks, where it comes from, how it was proved

Rules live in `scripts/review.py` (`RULES`). A rule exists here only where no tool the caller can run gives the
same answer from a read-only snapshot; the right column says which tool overlaps and how it differs.

Proved on the planted fixture (`tests/fixtures/account-review/sandbox/main.tf`, scored by `score.py` against
`expected.json`): every planted finding found, nothing else, tiers included, as an admin caller and as a role denied
what a real client user is denied. Prowler 5 (`prowlercloud/prowler:latest`, 2026-12-03) ran its overlapping checks on
the same fixture; differences below.

| Rule | Fires when | Source | Overlap and difference |
| --- | --- | --- | --- |
| `LAMBDA_NOT_OBSERVED` | A function with invocations has no alarm on `Errors` (directly or inside a metric-math alarm, with its `FunctionName`) that reaches someone (see Alert route): its own action, a composite alarm's, or an EventBridge rule's. An alarm on another metric only (`arv-duration-only`) does not count; nor does one in `INSUFFICIENT_DATA` for 7 days or more while the function ran after it entered that state: its metric or dimensions match nothing | Serverless Lens; `HARNESS_AWS_2` at runtime | Prowler `cloudwatch_alarm_actions_alarm_state_configured` flags an alarm without action (agrees on `arv-alarm-no-action`) but passes an alarm to a topic nobody subscribes to (`arv-dead-topic`). Config `cloudwatch-alarm-resource-check` does not cover Lambda |
| `LAMBDA_ERRORS` | Errors / invocations above 10 % on any day in the window | Trusted Advisor "high error rates" (same threshold) | Trusted Advisor needs Business support; Powerpipe `aws_thrifty` `lambda_function_high_error_rate` uses the same 10 % |
| `LAMBDA_THROTTLES` | Any throttled invocation | Serverless Lens PERF | — |
| `LAMBDA_TIMEOUT_PRESSURE` | Longest daily maximum duration ≥ 80 % of the timeout | Trusted Advisor "excessive timeouts" (which counts timeouts instead) | Powerpipe `lambda_function_excessive_timeout` compares average duration |
| `LAMBDA_RUNTIME` | Runtime deprecated, or deprecating within 180 days, per `references/lambda-runtimes.json` | AWS runtime support policy; Security Hub Lambda.2; Trusted Advisor 180-day notice | Prowler `awslambda_function_using_supported_runtimes` passed `python3.9` (deprecated 2025-12-15): its obsolete list lags the AWS table |
| `LAMBDA_ASYNC_FAILURE` | Invoked asynchronously (EventBridge, Scheduler, S3, SNS or another async principal) with no DLQ and no on-failure destination | AWS Config `lambda-dlq-check`; awslabs/serverless-rules | Prowler `awslambda_function_no_dead_letter_queue` failed all 10 fixture functions: it ignores on-failure destinations and invocation type, so queue-triggered and destination-backed functions are false positives |
| `LAMBDA_TRACING` | Tracing mode not `Active` | awslabs/serverless-rules "Lambda Tracing" | — |
| `LOG_RETENTION` | A log group never expires | awslabs/serverless-rules; `HARNESS_AWS_1` at runtime | Prowler `cloudwatch_log_group_retention_policy_specific_days_enabled` is the opposite policy: it fails retention under 365 days and passes "never expires" (compliance, not cost) |
| `SQS_DLQ` | A queue that is not a DLQ has no redrive policy | AWS Config `sqs-queue-dlq-check`; awslabs/serverless-rules | No Prowler check |
| `DLQ_NOT_OBSERVED` | A queue used as a DLQ or on-failure destination has no alarm reaching anyone | `HARNESS_AWS_4` at runtime | None found in Prowler, Config or Security Hub |
| `SQS_NOT_OBSERVED` | A live queue that is not a DLQ has no alarm on `ApproximateAgeOfOldestMessage` or `ApproximateNumberOfMessagesVisible` reaching anyone | AWS recommended alarms for SQS | Prowler and Security Hub have no backlog-alarm check; Powerpipe has none |
| `DLQ_HAS_MESSAGES` | A DLQ holds messages now | — | — |
| `SQS_MESSAGE_AGE` | Oldest message passed half the retention period on some day | — | — |
| `ECS_NOT_OBSERVED` | A running service has no alarm with its `ServiceName`, or on its load balancer target group, reaching anyone | `HARNESS_AWS_5` at runtime | — |
| `ECS_UNSTABLE` | Running below desired count, or a failed deployment | — | — |
| `ECS_NO_LOGS` | A running service's task definition has a container without `logConfiguration` | Security Hub ECS.9; Config `ecs-task-definition-log-configuration` | Prowler `ecs_task_definitions_logging_enabled` (not repeated in the Security tab). The collector keeps only container names and log drivers: environment variables and commands may hold secrets |
| `ECS_INSIGHTS` | Cluster with running services and Container Insights off | Security Hub ECS.12; Config `ecs-container-insights-enabled` | Prowler `ecs_cluster_container_insights_enabled` agrees |
| `S3_LIFECYCLE` | Bucket in the region without a lifecycle configuration | Security Hub S3.13; Config `s3-lifecycle-policy-check` | Prowler `s3_bucket_lifecycle_enabled` agrees |
| `ALARM_TOPIC_UNVERIFIED` | An alarm notifies a topic whose subscriptions the caller may not list | — | — |
| `LAMBDA_PC_UNUSED` | Provisioned concurrency on an alias or version whose busiest day (daily maximum of `ProvisionedConcurrencyUtilization`) stayed under 20 % | Lambda pricing: billed per GB-second whether used | Not in Cost Optimization Hub or Prowler. An idle function's IDLE detail adds its provisioned cost instead |
| `ELB_NO_HEALTHY_TARGET` | An ALB or NLB with traffic whose registered targets are all unhealthy (Lambda targets without health checks count as healthy): an incident | — | Prowler checks listener security, not targets |
| `ELB_NO_TARGETS` | An ALB or NLB with no target registered in any target group: tier 5 with its hourly cost. It answers internet scanners with 503s, so it has traffic and is not IDLE, but nothing is there to fail; the client account had two such dev balancers that first counted as tier 1 | — | — |
| `ELB_NOT_OBSERVED` | A load balancer with traffic has no alarm on `HTTPCode_ELB_5XX_Count`, `HTTPCode_Target_5XX_Count`, `UnHealthyHostCount` or `HealthyHostCount` reaching anyone | AWS recommended alarms for ELB | Not in Prowler or Security Hub. Proved with injected data; the planted fixture has no load balancer with healthy traffic |
| `EVENTS_FAILED` | `FailedInvocations` above 0 on any day for a rule on the default bus | EventBridge metrics | Not in Prowler or Security Hub. Planted: `arv-events-refused` targets a function without invoke permission |
| `EVENTS_NOT_OBSERVED` | An enabled rule with `Invocations` has no alarm on its `FailedInvocations` reaching anyone | EventBridge metrics | — |
| `EVENTS_TARGET_NO_DLQ` | A target of an enabled rule has no `DeadLetterConfig`: events it cannot deliver are dropped after retries | EventBridge retry policy and DLQs | Config has no managed rule for it. Rules created by other AWS services (`ManagedBy`) are skipped |
| `CONNECT_FAILURES` | `ThrottledCalls`, `CallsBreachingConcurrencyQuota` or `ContactFlowFatalErrors` (all flows added up) above 0 on any day | Amazon Connect CloudWatch metrics | Flow errors come only for flows with data in the last 14 days (`list_metrics`). Proved with injected data |
| `CONNECT_NOT_OBSERVED` | An active instance with calls (`CallsPerInterval`) or chats (`ConcurrentActiveChats`) has no alarm with its `InstanceId` on quota, throttling, flow errors or concurrency reaching anyone | Amazon Connect CloudWatch metrics | Proved with injected data; the planted instance takes no calls |
| `CONNECT_FLOW_LOGS` | `CONTACTFLOW_LOGS` is not `true` | Amazon Connect admin guide, flow logs | Each flow also needs a Set logging behavior block, which this does not read. Planted: `arv-desk-cc-q7k3` |
| `SFN_FAILED` | `ExecutionsFailed` or `ExecutionsTimedOut` above 0 on any day | Step Functions metrics | Not in Prowler or Security Hub. Planted: `arv-flow-failing` (a Fail state) |
| `SFN_NOT_OBSERVED` | A state machine with `ExecutionsStarted` has no alarm with its `StateMachineArn` on `ExecutionsFailed`, `ExecutionsTimedOut` or `ExecutionsAborted` reaching anyone | AWS recommended alarms for Step Functions | Planted both ways: `arv-flow-failing` (no alarm) and `arv-flow-good` (an alarm without action, routed by a composite alarm) |
| `APIGW_5XX` | 5xx responses above 10 % of requests on any day (REST `5XXError` by `ApiName`, HTTP `5xx` by `ApiId`, all stages added up) | API Gateway metrics; the Lambda rule's threshold | WebSocket APIs are not reviewed (other metrics). Two REST APIs with one name share their metrics in CloudWatch, so neither is judged: their monitoring row says can't tell. Planted: `arv-http-api`, whose integration may not invoke its function |
| `APIGW_NOT_OBSERVED` | An API with requests has no alarm with its `ApiName` or `ApiId` on 5xx reaching anyone | AWS recommended alarms for API Gateway | Planted good: `arv-rest-api`, whose alarm is routed by an EventBridge rule |
| `STREAM_ITERATOR_AGE` | A Kinesis or DynamoDB stream consumer's daily maximum `IteratorAge` passed 12 hours, half the default 24-hour retention | Lambda stream metrics | Proved with injected data: a planted stream would need 12 hours behind |
| `STREAM_NO_FAILURE_HANDLING` | An enabled Kinesis or DynamoDB stream trigger with unlimited retries, no record age limit and no on-failure destination (the defaults): one failing record blocks its shard until it expires | awslabs/serverless-rules "Lambda EventSourceMapping Failure Destination" | Planted: `arv-failing` reads `arv-stream-src` with the defaults |
| `TAG_MISSING` | Only in a tag scope: a resource linked to the tagged ones (a DLQ, a log group, a volume) that lacks the tag | Tagging for cost allocation and access control | Config `required-tags` checks every resource against a fixed list; this flags only what demonstrably belongs to the scope |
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

## Scope

`--find PHRASE` matches the words against tag values (not `aws:` keys), workload names and stack names, then lists resources named like them that nothing ties in; matching ignores case, spaces and punctuation, and accepts all words in any order. `--scope` takes the matching resources and everything in the same workload (linked by triggers, dead-letter queues, logs, load balancers or a stack). Tagged resources this skill does not review are counted from the Resource Groups Tagging API, so DynamoDB tables show up even when `dynamodb:ListTables` is denied. Without `tag:GetResources` a tag scope cannot be resolved; workload and stack scopes still work. `--by-tag KEY` builds one scoped report per value of the tag.

## Monitoring coverage

One row per live function, non-DLQ queue, ECS service, load balancer, enabled EventBridge rule, Connect instance, state machine and REST or HTTP API; idle resources and DLQs (a column of their queue) are left out. Each cell is decided by an existing rule on the resource, its log group, its DLQ or its cluster: `gap` when that rule's finding is open, `unknown` when the finding is UNVERIFIED or the alarms could not be read, `n/a` when the thing does not exist (no DLQ, not invoked asynchronously). The alert column is the route state below.

Each row gets a rating, computed, never written by a model: **at risk** when a failure finding (errors, throttles,
backlog near expiry, DLQ messages, undelivered events, rejected calls) sits on the resource, its DLQ or its log group
and an alarm cell is missing; **can be better** when any cell is missing; **can't tell** when cells are unknown;
**good** otherwise. A resource that failed but whose alarm reached someone is good: the rating is about whether the
team would hear, not whether nothing broke. No single score: an average would let five green checks hide a queue that
lost messages. The tab also lists, per check, how many resources pass (done well) and how many miss it (can be better).

## Alert route

An alarm reaches someone through its own actions, through a composite alarm whose rule names it in `ALARM(...)`, not `NOT ALARM(...)` (nested composites included) and which has actions, or through an enabled EventBridge rule with a target that takes `CloudWatch Alarm State Change` events for it (by name, prefix or ARN; a pattern with another operator counts, rather than claim nobody is told). PagerDuty, Opsgenie and Chatbot are often wired these last two ways: alarms without actions there are not gaps. Planted: `arv-flow-good-failed` (composite) and `arv-rest-api-5xx` (EventBridge rule).

Four states, each a different conclusion: the topic has **no confirmed subscriber** (nobody is alerted); its subscriptions **cannot be read** (`ALARM_TOPIC_UNVERIFIED`); a **confirmed subscriber** exists (a route, not proof anyone read it); and **delivery**, from the topic's `NumberOfNotificationsDelivered` and `NumberOfNotificationsFailed` (AWS/SNS, daily sums over the window). A topic whose deliveries all failed counts as reaching nobody. Otherwise a failing, alarmed finding says what the topic delivered, or that it delivered nothing while the resource failed: check the alarm fired. The counts are per topic, so they include other alarms on it; a snapshot collected before these metrics says "deliveries not read".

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
the first row of the summary; older ones are tier 2 when no alarm would tell anyone of the next one, and their detail says how many days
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
logging, throttling), DynamoDB, Step Functions, EventBridge rules on custom buses and Scheduler schedules (seen only as
triggers), Connect call recording storage and per-flow logging blocks, EC2, RDS, IAM, KMS,
cost per resource, S3 reads, and composite alarms (an alarm on a function counted only through a composite alarm is
not seen). Alarms on a load balancer target group do not count for `ECS_NOT_OBSERVED`.
