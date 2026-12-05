# Evidence: `aws-account-review` on a planted fixture, a template and a real account

Date: 2026-12-03. Sandbox: the `personal` profile, us-west-2 (empty before the run) for the fixture, us-east-1 for the
template. boto3 1.43.73, Terraform 1.14.4, Prowler `prowlercloud/prowler:latest` pulled 2026-12-03.

## Planted fixture

`tests/fixtures/account-review/sandbox/main.tf`: 63 resources, 19 planted findings, plus resources configured well.

| Caller | Calls | Denied | Score against `expected.json` |
| --- | --- | --- | --- |
| Admin | 100 (90 ok, 10 absent) | 0 | recall 1.00, precision 1.00, tiers and owners exact |
| `arv-client-shaped` role (denied what the client user is denied) | 99 (81 ok, 9 absent) | 9 | recall 1.00, precision 1.00, tiers exact |

The client-shaped run differs from the admin run exactly as `expected.json` says. The topic with no subscriber
becomes UNVERIFIED instead of a finding. The stack's queue looks idle, and its IDLE detail says membership came from tags only.

Two renders of one snapshot: identical SHA-256. Shuffling the order of the calls in the snapshot: identical bytes (unit test).

## Defects found only by running it

- **CloudFormation does not tag SQS queues** with `aws:cloudformation:stack-name`. The design assumed stack tags give
  membership. The first admin run called the stack's queue idle. Fix: read `ListStackResources` when CloudFormation is
  readable. When it is not readable, each IDLE finding says membership came from tags only. Planted as `arv-stack-queue`; both runs test it.
- **Lambda creates a function's log group under the function's role**, so CloudTrail named the function as the log
  group's owner. Fix: a Lambda log group takes its function's owner, or the function's creator if the function is gone.
- **Configuration findings crowded tier 1** on the real account: the tracing, runtime and retention findings of a
  failing function ranked with its failure. Fix: configuration rules always rank tier 4.
- **AWS-maintained resources** (Quick Setup `baseline-overrides-*`, canaries) got findings the account cannot act on.
  Fix: they are listed with their creation date and not reviewed.
- **Copy baseline crashed** in the browser on UNVERIFIED rows, which have no decision controls. Found by driving
  the page in Chrome; fixed. The copied JSON was checked against the baseline format.
- **A DLQ's message age peaked weeks before the run.** The detail now gives the day and says when messages were deleted unread.

## Re-run 2026-12-05: alert routes, Step Functions, APIs, streams

Same profile and region, 122 resources. Added: `arv-flow-failing` (Fail state, no alarm), `arv-flow-good` (its alarm has
no action; a composite alarm notifies `arv-alerts`), `arv-http-api` (integration may not invoke its function: every
request a 500), `arv-rest-api` (mock 200; its alarm is taken by the EventBridge rule `arv-alarm-router`), and a
DynamoDB stream into `arv-failing` with default retries.

| Caller | Calls | Denied | Score against `expected.json` |
| --- | --- | --- | --- |
| Admin | 146 (133 ok, 13 absent) | 0 | recall 1.00, precision 1.00, tiers exact |
| `arv-client-shaped` | 143 (122 ok, 12 absent) | 9 (API Gateway now among them) | recall 1.00, precision 1.00, tiers exact |

Both routes were found live: `arv-flow-good` through `arv-flow-good-composite` to a confirmed subscriber that
delivered, `arv-rest-api` through `arv-alarm-router`. Defect found by running: the stream finding named its source
`10.318`, the end of the stream ARN's timestamp; fixed. `STREAM_ITERATOR_AGE` needs a consumer 12 hours behind and is
proved with injected data only. Lambda and Container Insights leave two log groups that Terraform does not own; the
fixture README now deletes them.

## Prowler on the same fixture

| Prowler check | Agrees? | Why not |
| --- | --- | --- |
| `ecs_cluster_container_insights_enabled` | yes | |
| `s3_bucket_lifecycle_enabled` | yes | |
| `cloudwatch_alarm_actions_alarm_state_configured` | yes on the alarm without action | It passes the alarm to a topic with no subscriber, which `LAMBDA_NOT_OBSERVED` catches |
| `awslambda_function_using_supported_runtimes` | no | Passed `python3.9`, deprecated 2025-12-15: its obsolete list lags the AWS table |
| `awslambda_function_no_dead_letter_queue` | no | Failed all 10 functions: it ignores on-failure destinations and invocation type |
| `cloudwatch_log_group_retention_policy_specific_days_enabled` | no, by design | It fails retention under 365 days and passes "never expires": compliance, not cost |

## Repository template

`sqs-lambda-worker`, rendered with default answers, deployed to us-east-1, and sent three orders. The review found two
findings, both real. `alarm_email` defaults to empty, so the alarm topic has no subscriber: the Lambda alarm and the DLQ alarm
reach nobody (`LAMBDA_NOT_OBSERVED`, `DLQ_NOT_OBSERVED`). The template sandbox evidence of 2026-11-09 noted the same gap
as "Delivery to a person: UNVERIFIED". `alarm_email` stays optional; `HARNESS_AWS_6` now flags the missing subscription in that environment's plan.

## Real account (client, read-only user)

One region. Counts only; names stay out of the repository.

- 578 calls in 2 min 52 s, 21 denied, across 8 APIs: API Gateway v1 and v2, CloudFormation, `DescribeTrails`, Config, DynamoDB,
  Security Hub, and SNS subscriptions (14 topics).
- 351 resources (25 functions, 43 queues, 164 log groups, 103 buckets in the region, 1 ECS cluster and service, 14 topics);
  26 AWS-created, not reviewed.
- 198 findings: tier 1: 9, tier 2: 10, tier 4: 168, tier 5 (idle): 9, UNVERIFIED: 2.
- Tier 1 named the scheduled function that a manual spike earlier found failing 5 of 35 runs, and a dead-letter queue whose
  messages reach the 14-day retention and are deleted unread. Three findings were reproduced with their own CLI commands.
- Owners: tags 18, stack 38, CloudTrail creator 44, AWS-created 21, unknown 230.

## Not done

- **Powerpipe** was not run: it does not run natively on Windows. `references/coverage.md` explains why the design no
  longer depends on it.
- **The `ecs-web` and `apigw-lambda` templates** were not deployed for review.
- **More than one region** in one report. `--list-regions` finds them; each region gets its own snapshot and report.
