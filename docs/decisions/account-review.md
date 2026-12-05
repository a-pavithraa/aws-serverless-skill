# Decision: read-only review of a live AWS account

Date: 2026-12-03. Status: built as `skills/aws-account-review`; evidence in `docs/evidence/account-review-sandbox`.

## Why

A client account has years of hand-made resources, a few Terraform and CloudFormation projects, and no
access beyond one read-only IAM user. The client asked whether what is running is configured properly:
Lambda, ECS, SQS and S3, with lifecycle, runtimes, performance, dead-letter queues and observability.

The harness already checks these rules in Terraform before deploy. Nothing checks them in an account that
was never built from this repo, and the client will not grant AWS Config, Security Hub, Compute Optimizer
or Trusted Advisor access, so their findings are out of reach even where the services are on.

The question to answer is not "which resources break a rule" but "which running workloads fail without a
person finding out". Resource counts without that ranking produce hundreds of findings nobody reads.

## Ask the client first

> If one thing in this account stopped working at 2 a.m., which would you hear about first from a
> customer, and who would you call?

The answer names the critical workloads and an owner for each. It is the only input no API gives.

## What one read-only user can see

Probed 2026-12-03, one region, one call per API. Coverage is learned by calling: the user cannot read its
own IAM policies, so a run starts with this probe and the report prints it.

| Need | API | Result | Consequence |
| --- | --- | --- | --- |
| Functions, triggers, destinations | `lambda:List*`, `GetFunctionConfiguration`, `GetPolicy`, `ListEventSourceMappings`, `ListFunctionEventInvokeConfigs` | allowed | Full Lambda node; resource policies give the API Gateway, SNS, S3 and EventBridge edges the denied APIs hide |
| Queues, redrive | `sqs:ListQueues`, `GetQueueAttributes` | allowed | Full queue node and DLQ edge |
| Alarms, metrics | `cloudwatch:DescribeAlarms`, `GetMetricData` | allowed | Alarm → action edge; 90-day series |
| Logs | `logs:DescribeLogGroups`, `DescribeSubscriptionFilters`, `DescribeMetricFilters`, `StartQuery` | allowed | Retention, log-based alarms |
| Who created what | `cloudtrail:LookupEvents` | allowed | 90 days of management events |
| Trail configuration | `cloudtrail:DescribeTrails` | **denied** | Cannot say whether history older than 90 days exists anywhere |
| Stack membership | `cloudformation:ListStacks`, `DescribeStacks` | **denied** | Recovered from `aws:cloudformation:stack-name` tags via `tag:GetResources`; no templates, no drift |
| Alarm reaches a person | `sns:ListSubscriptions*`, `GetTopicAttributes` | **denied** | Every alarm chain ends at a topic: UNVERIFIED |
| HTTP entry points | `apigateway:GET` (v1, v2) | **denied** | Edges only from Lambda resource policies; no stage logging or throttling checks |
| Tables | `dynamodb:ListTables` | **denied** | Out of scope, reported UNVERIFIED |
| Schedules, routing | `events:ListRules`, `ListTargetsByRule`, `scheduler:ListSchedules`, `pipes:ListPipes`, `states:ListStateMachines` | allowed | Trigger edges |
| Buckets | `s3:ListAllMyBuckets`, `GetBucket{Notification,Lifecycle,Versioning,Logging,Tagging}`, `s3control:ListStorageLensConfigurations` | allowed | Configuration only; reads unmeasurable without Storage Lens advanced or data events |
| Containers | `ecs:List*`, `Describe*`, `application-autoscaling:DescribeScalableTargets`, `elbv2:Describe*` | allowed | Services, task definitions, scaling, target groups |
| AWS-managed findings | Config, Security Hub, Compute Optimizer, Health, Cost Explorer | **denied** | No managed findings, no runtime deprecation notices, no cost weighting |
| Own permissions | `iam:GetUser`, `SimulatePrincipalPolicy` | **denied** | Coverage comes from the probe above |

## Decision

One pipeline, each stage reading only the previous stage's files:

```
probe → collect (raw snapshot) → graph → rules → rank → baseline → render report.html
         live AWS, once            offline from here on: same snapshot, same bytes
```

| Change | Where | Proven by |
| --- | --- | --- |
| `collect.py`: boto3, a fixed list of calls, every page of every response written as returned, with the request that produced it, to `snapshot/<account>/<region>/<date>/`. AccessDenied is recorded as a result, not an error | new skill `aws-account-review/scripts` | fixture snapshot round-trips; denied call shows as UNVERIFIED |
| ~~Powerpipe runs during collection and its export is imported~~. Changed while building: Powerpipe queries live AWS, does not run natively on Windows, and its overlapping controls are a few lines each over data already collected. The rules cite Trusted Advisor, Config, Security Hub, serverless-rules and Powerpipe as sources; Prowler is the independent cross-check | `references/coverage.md` | Prowler comparison in the evidence |
| `review.py`: nodes are functions, queues, topics, alarms, rules, schedules, pipes, buckets, services, log groups. Edges from event source mappings, invoke configs, resource policies (`SourceArn`), EventBridge and Scheduler targets, S3 notifications, redrive policies, alarm actions and dimensions, stack tags | `review.py` | fixture graph matches a hand-drawn expected graph |
| Rules where no tool the caller can run answers from the snapshot: the harness rules at runtime (`HARNESS_AWS_1` log group with retention, `_2` function alarm, `_4` DLQ alarm, `_5` service alarm), alarm chain to a person, idle, owner. Each rule carries its source: awslabs/serverless-rules, the Lambda runtime deprecation table, the Serverless Lens, and a Security Hub control ID where one exists (Lambda.2, S3.13, ECS.12; others confirmed against the controls reference when written) | `review.py` | `test_account_review` on the fixture snapshots |
| Live means traffic in 90 days: Lambda `Invocations`, SQS `NumberOfMessagesSent`, ECS running tasks, S3 `BucketSizeBytes` or `NumberOfObjects` changed. Idle means none of that, no inbound edge and no stack tag. A function with a resource policy for a denied service (API Gateway, SNS) has an edge and is not idle | `review.py` | planted 60-day cron is live; planted orphan is idle |
| Ranking by harm, fixed tiers, ties broken by identity: 1 live, failing (errors, DLQ depth, message age) and the alarm chain does not reach a person; 2 live and no alarm chain; 3 live, failing, observed; 4 configuration (runtime, retention, lifecycle, tracing, redrive, Container Insights), whatever the resource's state; 5 idle. AWS-maintained resources are listed, not reviewed | `review.py` | tiers in `expected.json` |
| Ownership, first match wins, evidence kept: tag `owner` or `project`; stack membership (`ListStackResources` when readable, else the `aws:cloudformation:stack-name` tag, which SQS queues never get); CloudTrail `Create*` user within 90 days; AWS-managed name patterns (Quick Setup, canaries, `amazon-connect-*`, `sagemaker-studio-*`); otherwise `unknown`. Name suffixes (`-dev`, `Pgtest`) are shown as hints, never as an owner | `review.py` | fixture with one resource per source |
| Finding identity and baseline reuse `aws-iac-team-harness/scripts/baseline.py` unchanged: `id` is the rule, `root` is `account:region`, `resource` is the ARN. Fix and delete become entries whose `reason` says so and whose `expires` is the deadline | `baseline.py` import | expired entry reappears; unmatched entry retires |
| Added 2026-12-04, after a review of the report and of the cost and security pillars: Workloads open on a ranked list (one row per workload: why its resources belong together, the most important finding, owner) and expand one at a time with a first step and its read-only command; arrows are labelled and listed in words, also when the group is too big to draw. A function counts as alarmed only through an alarm on `Errors` that has had data; `ECS_NO_LOGS`; a Cost tab (Cost Explorer with `--cost`, Cost Optimization Hub, log storage); a Security tab from Prowler output; one linked-findings note (queue behind, consumer failing). JSON log format was considered and left out: `Text` does not mean unstructured | `review.py`, `render.py`, `collect.py` | planted `arv-duration-only` and `arv-plain-svc` found exactly; `DenialPropertyTest` (50 random denial sets) found a crash in the new code before release |
| Added 2026-12-04, after the first client report called three functions "failing right now" when two last failed 78 and 88 days earlier: failures older than 7 days leave tier 1 and the headline. Agent notes through `--evidence` / `--notes`, validated (cited findings exist, one read-only command). Provisioned concurrency under 20 % on its busiest day, load balancers (idle, no healthy target, as workload links), and EC2 leftovers (stopped 30 days, unattached volumes, unused Elastic IPs) with monthly estimates; rightsizing stays with Cost Optimization Hub | `review.py`, `render.py`, `collect.py` | planted `arv-provisioned`, `arv-lb-idle`, `arv-lb-empty`, `arv-idle-volume`, `arv-idle-eip` found exactly; `RecencyTest`, `NotesTest`, `Ec2Test`. The live run found two bugs the unit tests could not: ALB `RequestCount` skips requests rejected for want of a target, so the planted 503 balancer looked idle (now `ProcessedBytes`); and daily metric buckets started at the collection minute, not midnight UTC, so every failure date could be a day early (now aligned) |
| Added 2026-12-04, after the 411-finding client report ran to 94,000 px in one tab: tasks, workloads and findings are collapsed rows paged in the browser (25 findings, 10 workloads, 8 resources a page; everything shows without JavaScript); tier dots replace coloured borders; the headline names the latest unalarmed failure and its day; a workload leads with its failure, not its missing alarm; To do splits each task into a read-only check and the owner's change; Start here says what was not read (security, spend, denied calls); idle counts use one number everywhere; decisions show Draft / Copied / loaded from the baseline. Codex's design prototype moved to `docs/design/` so it does not ship with the skill | `render.py`, `review.py` (failure first in a workload) | `test_headline_names_the_latest_failure_and_counts_agree`; client report: All findings 94,193 px to 1,466 px, Cost 13,937 to 1,921; desktop and a 390 px frame checked in Chrome, no horizontal overflow |
| Added 2026-12-04, after a second outside review argued to narrow the scope and hand off to existing skills: four alert-route states (no confirmed subscriber, unreadable, confirmed, and SNS deliveries; a topic whose deliveries all fail reaches nobody); tier 3 says an alert is routed, not that anyone was told; owners shown as likely owners; a load balancer with nothing behind it that still gets requests says to find the caller before deleting; a Copy investigation request on each failure, built from the finding; SKILL.md gains the reply format (at most three decisions) and a Handoffs table. Declined: a sizing mode (Compute Optimizer and Power Tuning do it; Power Tuning invokes the function), and further cost and dashboard work | `review.py`, `render.py`, `collect.py`, `SKILL.md` | `DeliveryTest`, `InvestigationRequestTest`; on the client account two of four targetless load balancers still received 328 MB and 114 MB in 90 days. SNS delivery metrics collected live: a test topic in the sandbox account read back 2 delivered, 0 failed. On the client account, where the role may not list subscriptions, one alarm topic had delivered 916 notifications in 90 days: deliveries now settle a route the denied list cannot, since SNS delivers only to confirmed subscribers |
| Added 2026-12-04, because many teams need the same answer for their own product and most miss monitoring rather than function: `--find` turns words ("booking site") into tag, workload or stack scopes; `--scope` reviews what matches plus everything linked to it, with `TAG_MISSING` on linked resources that lack the tag and a count of tagged types not reviewed (DynamoDB tables, task definitions); `--by-tag KEY` writes one report per team and an index from one collection. A Monitoring tab: per live function, queue, service and load balancer, logs, failure alarm, failed events kept, tracing, Container Insights and whether the alert reaches anyone. New rules `SQS_NOT_OBSERVED` (backlog alarm) and `ELB_NOT_OBSERVED` (5xx or unhealthy-host alarm). Can't see names the IAM action behind each denied call and offers a read-only policy for the owner to grant. A failing resource whose alert route cannot be read now says so | `review.py`, `render.py`, `SKILL.md`, `coverage.md`, sandbox | Planted `arv-desk` product (tagged function, queue and DynamoDB table; an untagged DLQ and log group; a stack; an unrelated `arv-desk-legacy`) found exactly as admin and as the client-shaped role; `ScopeTest`. On the client account, `--find` with the product's name resolved to its `Project` tag, 18 resources, every live one with a monitoring gap. The new backlog and error-alarm rules took the client's tier 2 from 16 to 32. A short-list bug found on the scoped report: with 25 findings or fewer the page script stopped and every tab stayed hidden (fixed; tests do not run the page's JavaScript) |
| Added 2026-12-04, because the owner asked which parts are good and which can be better, and whether EventBridge rules and Connect instances were covered (they were not; S3 has lifecycle only and security through Prowler): EventBridge rules on the default bus and Amazon Connect instances become reviewed resources, with `EVENTS_FAILED`, `EVENTS_NOT_OBSERVED`, `EVENTS_TARGET_NO_DLQ`, `CONNECT_FAILURES`, `CONNECT_NOT_OBSERVED` and `CONNECT_FLOW_LOGS`. Each live resource gets a computed rating (at risk, can be better, can't tell, good) and the Monitoring tab lists, per check, what is done well and what can be better. Declined: a single 0-100 score, because an average hides one lost queue behind five green checks; call-recording storage (not hygiene unless the team must record) | `collect.py`, `review.py`, `render.py`, `SKILL.md`, `coverage.md`, sandbox | Planted `arv-events-refused` (every delivery refused, no alarm, no DLQ) and `arv-events-good` found exactly as admin and as the client-shaped role, rated at risk and good. Connect could not be planted: an AISPL account may not create instances; `EventBridgeConnectTest` injects the metrics, including flow errors split across two flows. On the client account: 13 rules and 2 Connect instances reviewed; a rule that stops databases failed to deliver on all 90 days and an Amazon Inspector Classic rule weekly, nobody alerted; both Connect instances have flow logs on and no alarm; no live resource rated good |
| Added 2026-12-05, after a review of what the rules cannot see: an alarm without actions reaches someone through a composite alarm that names it or an EventBridge rule on alarm state changes (mature accounts page this way, and were called unmonitored); Step Functions (`SFN_FAILED`, `SFN_NOT_OBSERVED`) and REST and HTTP APIs (`APIGW_5XX`, `APIGW_NOT_OBSERVED`), which this repository's templates create; stream triggers that retry a failing record forever (`STREAM_NO_FAILURE_HANDLING`) or fall 12 hours behind (`STREAM_ITERATOR_AGE`). The summary lists each tier-1 resource once, at most ten, with an investigation request on the three most recent | `collect.py`, `review.py`, `render.py`, `SKILL.md`, `coverage.md` | `AlertRouteTest`, `StepFunctionsApiStreamTest`; the planted fixture, re-run 2026-12-05 with both routes, both API types, two state machines and a DynamoDB stream: exact for both callers. A DynamoDB stream ARN ends in a timestamp with colons; it was first labelled `10.318` |
| `render.py` writes one self-contained `report.html` (CSS and JS inline, no network). A verdict sentence and a bar of open findings by tier, then tabs (changed 2026-12-04, after the first version read as a list): Start here (first actions, hygiene ratios, workloads at risk), To do (one task per rule with owners, 90-day sparklines and the fix command where one exists), Workloads (resources joined by triggers, dead-letter links and stacks, drawn left to right), All findings, Can't see, Decisions. Each finding shows the one CLI command that reproduces it (from the recorded request) and owner and action fields; **Copy baseline** emits `baseline.json` entries | `render.py` | render twice from one snapshot, same SHA-256 |
| Snapshots and reports hold client names and account IDs: written outside the repo, never published, `.gitignore` covers `snapshot-*.json` and `report*.html` | skill instructions | — |

### Collector or Steampipe

Steampipe could collect too, with pagination and regions handled. Its tables reshape responses and hydrate
columns with extra calls, so a denied column and a missing value look alike, and the snapshot would not be
the raw responses. boto3 with a fixed call list keeps the snapshot raw and the denial explicit.

## How we know it is right

| Check | What it shows | How |
| --- | --- | --- |
| Planted fixture | Recall and precision on known answers | Terraform in the `personal` sandbox profile, region us-west-2, which held no Lambda, SQS, ECS or log groups on 2026-12-03, so every finding there belongs to the fixture (buckets are listed globally: the collector keeps only those whose location is the region). Planted: a function without alarm, a DLQ without alarm, a log group without retention, a deprecated runtime, an unalarmed service, a 60-day cron, an orphan function, a versioned bucket without lifecycle; and the same set configured well. `expected.json` lists the planted findings; the run must match it exactly |
| Client-shaped permissions | UNVERIFIED paths without the client | In the sandbox, a role that denies what the client user is denied (SNS subscriptions, CloudFormation, API Gateway, DynamoDB, `DescribeTrails`, Config, Security Hub, Compute Optimizer, Health, Cost Explorer, IAM). The fixture reviewed as that role must report exactly those as UNVERIFIED |
| Repo templates | The rules agree with what this repo calls correct | Deploy each `creating-aws-projects` template to the sandbox, review it: no findings except the ones listed per template with a reason (an unconfirmed alarm-topic subscription is expected there) |
| Independent tool | The rules agree with someone else's | Prowler on the same account for the overlapping checks (runtime, log retention, lifecycle, Container Insights); each disagreement written down with its cause |
| Determinism | The report depends only on the snapshot | Two renders, one snapshot: identical bytes. Two collections a day apart: differences only in metric values |
| Owners | False-positive rate in the real account | The share of findings the client marks accept or "not idle" in the baseline |
| Every finding | Anyone can check it without us | Its CLI command, run by the reader |

## Not done

- **One report per region.** `collect.py --list-regions` finds the regions in use; each gets its own snapshot and report.
- **Longer history.** CloudTrail lookup covers 90 days; a resource created earlier gets an owner only from tags or stacks.
- **S3 reads.** Unmeasurable as this user. The report says what Storage Lens advanced would add and that it is a paid change in the client's account. Buckets are never called idle.
- **Template finding.** `sqs-lambda-worker` with default answers has an alarm topic nobody subscribes to; the review flags it. Decided 2026-12-04: `alarm_email` stays optional, because environments decide at different times; `HARNESS_AWS_6` flags an alarm topic without a subscription in each environment's plan, as a soft fail.
- **Templates not reviewed live:** `ecs-web`, `apigw-lambda`, `apigw-step-functions`, `alb-ec2`.
- **Not covered:** API Gateway stage settings and WebSocket APIs, DynamoDB tables, Step Functions definitions, EventBridge custom buses, EC2, RDS, IAM, security checks (run Prowler for those).
- **Repo name.** The skill covers ECS and S3, not only serverless; the repo and marketplace rename is a separate decision.
