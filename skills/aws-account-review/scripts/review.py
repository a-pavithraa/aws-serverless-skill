#!/usr/bin/env python3
"""Review a snapshot from collect.py: findings ranked by harm, owners, and a self-contained HTML report.

Usage:
    python review.py SNAPSHOT [--baseline PATH | --no-baseline] [--prowler prowler.ocsf.json] --html report.html [--json findings.json]
                     [--evidence evidence.json] [--notes notes.json]

--evidence writes what the agent needs to explain the worst workloads; the agent writes notes.json from it (see
SKILL.md) and --notes renders those notes, labelled as the agent's, after checking every finding they cite exists
and that their command only reads.

Decisions come from baseline.json beside --html, where serve.py saves them, unless --baseline names another file.

Offline and deterministic: the same snapshot (and baseline) gives the same bytes. "Today" is the
snapshot's collection date, so baseline expiry and runtime deprecation are judged as of collection.

Tiers, by harm:
  1  live, failing in the last 7 days, and nobody is alerted
  2  live and nobody would be alerted (including failures older than 7 days: nobody would hear of the next one)
  3  live and failed in the window, alarmed (or the alarm chain cannot be checked)
  4  configuration findings on resources that are not idle
  5  idle: no traffic in the window, no trigger, no stack, not created by AWS
An idle resource gets only its IDLE finding: fixing the configuration of something to delete is waste.
Findings this caller cannot check are listed as UNVERIFIED, never as passes.
"""

import argparse
import json
import math
import re
import sys
from collections import namedtuple
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent.parent / "aws-iac-team-harness" / "scripts"))
sys.path.insert(0, str(HERE))
try:  # reused unchanged from aws-iac-team-harness; only decisions need it
    import baseline  # noqa: E402
except ImportError:
    baseline = None
import render  # noqa: E402

RUNTIMES = json.loads((HERE.parent / "references" / "lambda-runtimes.json").read_text(encoding="utf-8"))
# Only close fits: a rule whose check matches the practice, not one in the same area (see the research note it names)
WELL_ARCHITECTED = json.loads((HERE.parent / "references" / "well-architected.json").read_text(encoding="utf-8"))
RECENT_DAYS = 30
ERROR_RATE = 0.10          # Trusted Advisor "high error rates": more than 10 % on a day
TIMEOUT_PRESSURE = 0.80    # maximum duration at 80 % of the timeout
# half the default 24-hour retention of Kinesis and DynamoDB streams, as SQS_MESSAGE_AGE uses half a queue's retention
STREAM_BEHIND_MS = 12 * 3600 * 1000
RUNTIME_NOTICE_DAYS = 180  # Trusted Advisor lists runtimes deprecating within 180 days
RECENT_FAILURE_DAYS = 7    # a failure this recent is "failing now"; older ones are history in the window
SILENT_DAYS = 7            # an alarm without data this long while its function ran watches the wrong metric
# shortcut: us-east-1 log storage price per GB-month; other regions differ by cents. Use the Price List API if exactness matters.
LOG_PRICE_GB_MONTH = 0.03
# shortcut: us-east-1 prices for the estimates below; other regions differ a little. Price List API if exactness matters.
EBS_PRICE_GB_MONTH = {"gp3": 0.08, "gp2": 0.10, "io1": 0.125, "io2": 0.125, "st1": 0.045, "sc1": 0.015, "standard": 0.05}
EIP_PRICE_MONTH = 3.60           # $0.005 an hour for a public IPv4 address
LB_PRICE_MONTH = 16.43           # an ALB or NLB hour, before capacity units
PC_PRICE_GB_SECOND = {"x86_64": 0.0000041667, "arm64": 0.0000033334}
PC_UNUSED = 0.20                 # provisioned concurrency whose busiest day used less than this share
STOPPED_DAYS = 30
SECONDS_A_MONTH = 30 * 86400
HOURS_A_MONTH = 730
NAT_PRICE_MONTH = 0.045 * HOURS_A_MONTH
ENDPOINT_PRICE_AZ_MONTH = 0.01 * HOURS_A_MONTH  # an interface endpoint, per Availability Zone it has a network interface in
API_CACHE_PRICE_HOUR = {"0.5": 0.02, "1.6": 0.038, "6.1": 0.2, "13.5": 0.25, "28.4": 0.5, "58.2": 1.0, "118": 1.9, "237": 3.8}
DDB_PRICE_HOUR = {"read": 0.00013, "write": 0.00065}  # one provisioned capacity unit
SHARD_PRICE_MONTH = 0.015 * HOURS_A_MONTH
SHARD_BYTES_DAY = 1024 * 1024 * 86400  # 1 MiB/s written per shard
ALARM_PRICE_MONTH = {"standard": 0.10, "high": 0.30}  # per metric the alarm reads
CAPACITY_UNUSED = 0.20  # tables and streams whose busiest day averaged less than this share of what is provisioned
MIN_MONTHLY = 1.0       # waste below this a month is not worth a finding
ASYNC_PRINCIPALS = {"events.amazonaws.com", "s3.amazonaws.com", "sns.amazonaws.com", "iot.amazonaws.com",
                    "logs.amazonaws.com", "ses.amazonaws.com", "config.amazonaws.com"}
OWNER_TAGS = ("owner", "team", "project", "application", "app", "service")
AWS_MANAGED = [re.compile(p) for p in (
    r"^baseline-overrides-", r"^cwsyn-", r"^aws-quicksetup-", r"^AWS-QuickSetup", r"^amazon-connect-",
    r"^sagemaker-studio-", r"^aws-controltower-", r"^AWSControlTower", r"^StackSet-AWS-QuickSetup",
    r"^StackSet-AWSControlTower", r"^aws-cloudtrail-logs-",
    r"^cdk-[a-z0-9]+-(assets|container-assets)-", r"^elasticbeanstalk-", r"^cf-templates-",
    r"^aws-sam-cli-managed-", r"^/aws/lambda/(aws-controltower|AWSControlTower|cwsyn-|baseline-overrides-)",
    r"^aws-athena-query-results-", r"^config-bucket-", r"^/aws/vendedlogs/")]
NAME_HINTS = [(re.compile(p, re.I), h) for p, h in (
    (r"(pg)?test", "name says test"), (r"[-_]dev\b", "name says dev"), (r"[-_]old\b|backup|copy", "name says copy"),
    (r"temp|tmp", "name says temporary"))]

# id: (title, why and source, Security Hub control, harness rule, fix)
RULES = {
    "LAMBDA_NOT_OBSERVED": ("Live function: nobody is alerted",
                            "Failures go unnoticed. Serverless Lens OPS; harness rule at runtime.", "",
                            "HARNESS_AWS_2", "Alarm on Errors (and Throttles) with an action to a topic someone is subscribed to."),
    "LAMBDA_ERRORS": ("Function errors above 10 % on a day", "Trusted Advisor 'AWS Lambda functions with high error rates'.",
                      "", "", "Read the function's logs for the failing days; fix or route failures to a DLQ or destination."),
    "LAMBDA_THROTTLES": ("Function throttled", "Throttled invocations are dropped or retried. Serverless Lens PERF.",
                         "", "", "Raise reserved concurrency or the account limit, or smooth the caller."),
    "LAMBDA_TIMEOUT_PRESSURE": ("Duration close to the timeout", "Runs near the timeout fail under load. Trusted Advisor 'excessive timeouts'.",
                                "", "", "Find the slow dependency; raise the timeout only with a reason."),
    "LAMBDA_RUNTIME": ("Deprecated or soon-deprecated runtime", "No security patches after deprecation; AWS blocks updates later. Lambda runtime support policy.",
                       "Lambda.2", "", "Move to a supported runtime and test."),
    "LAMBDA_ASYNC_FAILURE": ("Async trigger, no DLQ or on-failure destination", "Events are lost after retries. AWS Config lambda-dlq-check; awslabs/serverless-rules.",
                             "", "", "Add an on-failure destination (or DLQ) and alarm on it."),
    "LAMBDA_TRACING": ("No active tracing", "No request trace across services. awslabs/serverless-rules 'Lambda Tracing'.",
                       "", "", "Enable active tracing (X-Ray) or the OpenTelemetry layer the team uses. The function's role needs xray:PutTraceSegments and xray:PutTelemetryRecords (AWSXRayDaemonWriteAccess), or the update is refused."),
    "LOG_RETENTION": ("Log group never expires", "Logs grow and are paid for forever. awslabs/serverless-rules; harness rule at runtime.",
                      "", "HARNESS_AWS_1", "Set a retention period that matches how long anyone reads these logs. "
                      "Older events are deleted once it is set: export what must be kept first."),
    "SQS_DLQ": ("Queue without dead-letter queue", "A poison message is retried until it expires. AWS Config sqs-queue-dlq-check; awslabs/serverless-rules.",
                "", "", "Add a redrive policy to a DLQ, and alarm on the DLQ."),
    "DLQ_NOT_OBSERVED": ("Dead-letter queue: nobody is alerted", "Failed messages pile up unseen. Harness rule at runtime.",
                         "", "HARNESS_AWS_4", "Alarm on ApproximateNumberOfMessagesVisible > 0 with an action someone receives."),
    "SQS_NOT_OBSERVED": ("Live queue: nobody is alerted when it backs up",
                         "A stalled or slow consumer goes unseen until messages expire. AWS recommended alarms for SQS.",
                         "", "HARNESS_AWS_10", "Alarm on ApproximateAgeOfOldestMessage (or ApproximateNumberOfMessagesVisible) with an "
                                 "action someone receives, at a threshold the team can act on."),
    "DLQ_HAS_MESSAGES": ("Dead-letter queue holds messages", "Work has already failed and is waiting.", "", "",
                         "Inspect the messages, fix the cause, redrive or discard."),
    "SQS_MESSAGE_AGE": ("Messages close to expiry", "Oldest message older than half the retention period: messages will be lost.",
                        "", "", "Find why the consumer is behind or missing."),
    "ECS_NOT_OBSERVED": ("Running service: nobody is alerted", "Harness rule at runtime.", "", "HARNESS_AWS_5",
                         "Alarm on the service (CPU, memory, running task count, or its target group) with an action."),
    "ECS_UNSTABLE": ("Service below desired count", "Fewer tasks than desired, or a failed deployment.", "", "",
                     "Read the service events and stopped-task reasons."),
    "ECS_NO_LOGS": ("Container without a log driver", "Its output is lost: nothing to read when the task fails.", "ECS.9", "HARNESS_AWS_12",
                    "Add a logConfiguration (awslogs or FireLens) to every container in a new task definition revision."),
    "ECS_INSIGHTS": ("Cluster without Container Insights", "No task-level metrics. Security Hub ECS.12.", "ECS.12", "",
                     "Enable Container Insights on the cluster (cost: per metric)."),
    "S3_LIFECYCLE": ("Bucket without lifecycle rule", "Objects (and old versions) are kept and paid for forever. Security Hub S3.13.",
                     "S3.13", "", "Add expiration or transition rules; for versioned buckets, expire noncurrent versions."),
    "ALARM_TOPIC_UNVERIFIED": ("Alarm topic: subscribers cannot be read", "The caller may not list subscriptions; alarms may reach nobody.",
                               "", "", "Ask the account owner who receives this topic, or for sns:ListSubscriptionsByTopic."),
    "LAMBDA_PC_UNUSED": ("Provisioned concurrency mostly unused", "Billed every second whether used or not.", "", "",
                         "Lower it to what the busiest day used (put-provisioned-concurrency-config), schedule it with "
                         "Application Auto Scaling, or delete it (delete-provisioned-concurrency-config)."),
    "ELB_NO_HEALTHY_TARGET": ("Load balancer: no registered target is healthy", "Requests get 502/503 errors.", "", "",
                              "Read the targets' health reasons and fix the target or its health check."),
    "ELB_NOT_OBSERVED": ("Live load balancer: nobody is alerted on errors",
                         "5xx responses and unhealthy targets go unseen. AWS recommended alarms for ELB.", "", "HARNESS_AWS_9",
                         "Alarm on HTTPCode_ELB_5XX_Count and UnHealthyHostCount (NLB: UnHealthyHostCount) with an action."),
    "ELB_NO_TARGETS": ("Load balancer with nothing behind it", "No target registered: it answers every request with 503 and "
                       "is billed by the hour. Usually an environment that was scaled down or abandoned.", "", "",
                       "Confirm with the owner, then delete it, or register the targets it should serve. If it "
                       "still receives requests, find what calls it first."),
    "EVENTS_FAILED": ("Rule failed to deliver events", "EventBridge gave up on these events after retries: the target "
                      "never ran for them.", "", "", "Read the rule's targets and their permissions; add a dead-letter "
                      "queue to keep what fails."),
    "EVENTS_NOT_OBSERVED": ("Live rule: nobody is alerted when delivery fails",
                            "A target that stops accepting events (permissions, throttling, a deleted target) goes unseen.",
                            "", "HARNESS_AWS_11", "Alarm on FailedInvocations for the rule with an action someone receives."),
    "EVENTS_TARGET_NO_DLQ": ("Rule target without dead-letter queue", "Events EventBridge cannot deliver are dropped "
                             "after retries, with no copy to replay.", "", "",
                             "Give each target a DeadLetterConfig (an SQS queue), and alarm on that queue."),
    "CONNECT_FAILURES": ("Contact center rejected calls or a flow failed",
                         "Callers were turned away (throttled or over the concurrent-call quota) or a flow hit a system error.",
                         "", "", "Read which metric and day; raise the quota with AWS Support, or fix the failing flow."),
    "CONNECT_NOT_OBSERVED": ("Live contact center: nobody is alerted",
                             "Rejected calls and broken flows are noticed by callers first.", "", "",
                             "Alarm on CallsBreachingConcurrencyQuota, ThrottledCalls and ContactFlowFatalErrors with an action."),
    "CONNECT_FLOW_LOGS": ("Contact center without flow logs", "When a call goes wrong there is no record of the path it took "
                          "through the flows.", "", "", "Turn on contact flow logs for the instance (CloudWatch Logs; cost "
                          "per GB). Each flow also needs a Set logging behavior block."),
    "SFN_FAILED": ("State machine executions failed", "A failed or timed-out execution is work that did not finish.",
                   "", "", "Read the failed executions' history; add Retry and Catch to the states that fail."),
    "SFN_NOT_OBSERVED": ("Live state machine: nobody is alerted when executions fail",
                         "Failed workflows go unseen. AWS recommended alarms for Step Functions.", "", "HARNESS_AWS_8",
                         "Alarm on ExecutionsFailed (and ExecutionsTimedOut) with an action someone receives."),
    "APIGW_5XX": ("API 5xx errors above 10 % on a day", "Callers got server errors: a failing integration or its permissions.",
                  "", "", "Read the API's access or execution logs for those days, then the integration's own errors."),
    "APIGW_NOT_OBSERVED": ("Live API: nobody is alerted on server errors",
                           "5xx responses reach callers before anyone on the team. AWS recommended alarms for API Gateway.",
                           "", "HARNESS_AWS_7", "Alarm on 5XXError (HTTP APIs: 5xx) with an action someone receives."),
    "STREAM_ITERATOR_AGE": ("Stream consumer far behind", "Records older than the stream's retention are deleted unread.",
                            "", "", "Find why the function is slow or failing on this batch; a failing record blocks its shard."),
    "STREAM_NO_FAILURE_HANDLING": ("Stream trigger retries a failing record until it expires",
                                   "One bad record blocks its shard: everything behind it waits, then expires. "
                                   "awslabs/serverless-rules 'Lambda EventSourceMapping Failure Destination'.", "", "",
                                   "Set MaximumRetryAttempts (or MaximumRecordAgeInSeconds), turn on "
                                   "BisectBatchOnFunctionError, and add an on-failure destination."),
    "S3_LIFECYCLE_GAPS": ("Lifecycle rules keep old versions or unfinished uploads",
                          "A versioned bucket without a noncurrent-version expiry keeps every overwritten and deleted object; "
                          "parts of uploads that never finished are billed until aborted. Trusted Advisor 'incomplete multipart "
                          "upload abort configuration'.", "", "",
                          "Add NoncurrentVersionExpiration (versioned buckets) and AbortIncompleteMultipartUpload to the "
                          "lifecycle configuration. put-bucket-lifecycle-configuration replaces every rule: include the existing ones."),
    "CLOUDTRAIL_DUPLICATE": ("Trail records management events another trail already records",
                             "Only the first copy of management events in a Region is free; each further copy is billed, "
                             "$2.00 per 100,000 events. CloudTrail pricing.", "", "",
                             "Keep one trail for management events here; turn them off on the others (put-event-selectors) "
                             "or delete those trails, after checking nothing reads their bucket or log group."),
    "APIGW_CACHE_UNUSED": ("API cache never hit", "A stage cache is billed by the hour from the moment it is enabled, "
                           "whether any method uses it or not.", "", "",
                           "Turn the stage cache off, or enable caching on the methods meant to use it."),
    "DDB_CAPACITY_UNUSED": ("Provisioned table capacity mostly unused", "Provisioned read and write capacity is billed by the "
                            "hour whether used or not.", "", "",
                            "Lower the provisioned capacity (or the auto scaling minimum) to what the busiest day needs, or "
                            "switch the table to on-demand."),
    "KINESIS_SHARDS_UNUSED": ("Stream shards mostly unused", "Each provisioned shard is billed by the hour, about $10.95 a "
                              "month, whether data arrives or not.", "", "",
                              "Reduce the shard count (update-shard-count) to what the busiest day needs, or delete the "
                              "stream if nothing writes to it."),
    "ALARM_ORPHANED": ("Alarm on a resource that no longer exists", "It can never fire, and is billed every month.", "", "",
                       "Confirm the resource is gone, then delete the alarm (delete-alarms)."),
    "TAG_MISSING": ("Linked to the scope, but untagged", "Tag-based reports, cost allocation and access policies miss it.",
                    "", "", "Add the scope's tag, so the next scoped review and the bill find it without the link."),
    "IDLE": ("Idle", "No traffic in the window, no trigger, no stack, not AWS-created.", "", "",
             "Confirm with the owner, then delete (export data first)."),
}
RULE_ORDER = {rule: index for index, rule in enumerate(RULES)}
# What "idle" means for each kind of resource, as the finding's title; the rule stays IDLE for baselines and filters.
IDLE_TITLES = {"function": "Function not invoked in the window", "queue": "Queue with no messages in the window",
               "service": "ECS service scaled to zero", "cluster": "ECS cluster with nothing running",
               "log_group": "Log group of a deleted function", "load_balancer": "Load balancer with no traffic",
               "instance": "Instance stopped 30 days or more", "volume": "Volume not attached to any instance",
               "address": "Elastic IP not attached to anything", "nat_gateway": "NAT gateway with no traffic",
               "vpc_endpoint": "Interface endpoint with no traffic"}
# what a workload is named after: what does the work, never a volume, address or log group when anything else is there
NAME_RANK = {kind: 0 for kind in ("function", "service", "queue", "state_machine", "api")}
NAME_RANK.update({kind: 1 for kind in ("instance", "load_balancer", "event_rule", "connect_instance", "cluster", "bucket", "topic")})
TOPIC = "<arn-of-a-topic-someone-receives>"
# CLI that applies the fix to one resource; it changes the account, so the owner runs it, never the review.
FIX_COMMANDS = {
    "LOG_RETENTION": lambda f, cli: f"aws logs put-retention-policy {cli} --log-group-name {f['name']} --retention-in-days 30",
    "LAMBDA_TRACING": lambda f, cli: (f"aws lambda update-function-configuration {cli} --function-name {f['name']} "
                                      "--tracing-config Mode=Active"),
    "ECS_INSIGHTS": lambda f, cli: (f"aws ecs update-cluster-settings {cli} --cluster {f['name']} "
                                    "--settings name=containerInsights,value=enabled"),
    "LAMBDA_NOT_OBSERVED": lambda f, cli: (
        f"aws cloudwatch put-metric-alarm {cli} --alarm-name {f['name']}-errors --namespace AWS/Lambda --metric-name Errors "
        f"--dimensions Name=FunctionName,Value={f['name']} --statistic Sum --period 300 --evaluation-periods 1 --threshold 0 "
        f"--comparison-operator GreaterThanThreshold --treat-missing-data notBreaching --alarm-actions {TOPIC}"),
    "DLQ_NOT_OBSERVED": lambda f, cli: (
        f"aws cloudwatch put-metric-alarm {cli} --alarm-name {f['name']}-not-empty --namespace AWS/SQS "
        f"--metric-name ApproximateNumberOfMessagesVisible --dimensions Name=QueueName,Value={f['name']} --statistic Maximum "
        f"--period 300 --evaluation-periods 1 --threshold 0 --comparison-operator GreaterThanThreshold "
        f"--treat-missing-data notBreaching --alarm-actions {TOPIC}"),
    "SQS_NOT_OBSERVED": lambda f, cli: (
        f"aws cloudwatch put-metric-alarm {cli} --alarm-name {f['name']}-backlog --namespace AWS/SQS "
        f"--metric-name ApproximateAgeOfOldestMessage --dimensions Name=QueueName,Value={f['name']} --statistic Maximum "
        f"--period 300 --evaluation-periods 3 --threshold 900 --comparison-operator GreaterThanThreshold "
        f"--treat-missing-data notBreaching --alarm-actions {TOPIC}"),
    "ELB_NOT_OBSERVED": lambda f, cli: "" if ":loadbalancer/net/" in f["arn"] else (
        f"aws cloudwatch put-metric-alarm {cli} --alarm-name {f['name']}-5xx --namespace AWS/ApplicationELB "
        f"--metric-name HTTPCode_ELB_5XX_Count --dimensions Name=LoadBalancer,Value={f['arn'].split(':loadbalancer/', 1)[-1]} "
        f"--statistic Sum --period 300 --evaluation-periods 1 --threshold 5 --comparison-operator GreaterThanThreshold "
        f"--treat-missing-data notBreaching --alarm-actions {TOPIC}"),
    "EVENTS_NOT_OBSERVED": lambda f, cli: (
        f"aws cloudwatch put-metric-alarm {cli} --alarm-name {f['name']}-failed --namespace AWS/Events "
        f"--metric-name FailedInvocations --dimensions Name=RuleName,Value={f['name']} --statistic Sum --period 300 "
        f"--evaluation-periods 1 --threshold 0 --comparison-operator GreaterThanThreshold --treat-missing-data notBreaching "
        f"--alarm-actions {TOPIC}"),
    "CONNECT_NOT_OBSERVED": lambda f, cli: (
        f"aws cloudwatch put-metric-alarm {cli} --alarm-name {f['name']}-over-quota --namespace AWS/Connect "
        f"--metric-name CallsBreachingConcurrencyQuota --dimensions Name=InstanceId,Value={f['arn'].rsplit('/', 1)[-1]} "
        f"Name=MetricGroup,Value=VoiceCalls --statistic Sum --period 300 --evaluation-periods 1 --threshold 0 "
        f"--comparison-operator GreaterThanThreshold --treat-missing-data notBreaching --alarm-actions {TOPIC}"),
    "CONNECT_FLOW_LOGS": lambda f, cli: (f"aws connect update-instance-attribute {cli} --instance-id {f['arn'].rsplit('/', 1)[-1]} "
                                         "--attribute-type CONTACTFLOW_LOGS --value true"),
    "SFN_NOT_OBSERVED": lambda f, cli: (
        f"aws cloudwatch put-metric-alarm {cli} --alarm-name {f['name']}-failed --namespace AWS/States "
        f"--metric-name ExecutionsFailed --dimensions Name=StateMachineArn,Value={f['arn']} --statistic Sum --period 300 "
        f"--evaluation-periods 1 --threshold 0 --comparison-operator GreaterThanThreshold --treat-missing-data notBreaching "
        f"--alarm-actions {TOPIC}"),
    "APIGW_NOT_OBSERVED": lambda f, cli: (
        f"aws cloudwatch put-metric-alarm {cli} --alarm-name {f['name']}-5xx --namespace AWS/ApiGateway "
        + (f"--metric-name 5XXError --dimensions Name=ApiName,Value={f['name']} " if "/restapis/" in f["arn"] else
           f"--metric-name 5xx --dimensions Name=ApiId,Value={f['arn'].rsplit('/', 1)[-1]} ")
        + f"--statistic Sum --period 300 --evaluation-periods 1 --threshold 5 --comparison-operator GreaterThanThreshold "
        f"--treat-missing-data notBreaching --alarm-actions {TOPIC}"),
    "TAG_MISSING": lambda f, cli: f"aws resourcegroupstaggingapi tag-resources {cli} --resource-arn-list {f['arn']} --tags \"{f['tag']}\"",
}
# Alarms that count as watching a queue's backlog or a load balancer's errors.
BACKLOG_METRICS = ("ApproximateAgeOfOldestMessage", "ApproximateNumberOfMessagesVisible")
ELB_METRICS = ("HTTPCode_ELB_5XX_Count", "HTTPCode_Target_5XX_Count", "UnHealthyHostCount", "HealthyHostCount")
CONNECT_ALARM_METRICS = ("CallsBreachingConcurrencyQuota", "ThrottledCalls", "ContactFlowFatalErrors", "ContactFlowErrors",
                         "ConcurrentCallsPercentage", "ConcurrentActiveChatsPercentage")
CONNECT_FAILURE_METRICS = ("ThrottledCalls", "CallsBreachingConcurrencyQuota", "ContactFlowFatalErrors")
SFN_ALARM_METRICS = ("ExecutionsFailed", "ExecutionsTimedOut", "ExecutionsAborted")
API_ALARM_METRICS = ("5XXError", "5xx")
# What each finding's sparkline shows: (namespace, metric, statistic) per resource type.
SERIES = {"function": (("AWS/Lambda", "Invocations", "Sum"), ("AWS/Lambda", "Errors", "Sum")),
          "event_rule": (("AWS/Events", "Invocations", "Sum"), ("AWS/Events", "FailedInvocations", "Sum")),
          "queue": (("AWS/SQS", "NumberOfMessagesSent", "Sum"), ("AWS/SQS", "ApproximateAgeOfOldestMessage", "Maximum")),
          "state_machine": (("AWS/States", "ExecutionsStarted", "Sum"), ("AWS/States", "ExecutionsFailed", "Sum")),
          "api": (("AWS/ApiGateway", "Count", "Sum"), ("AWS/ApiGateway", "5XXError", "Sum"))}
# Configuration findings never outrank failures and missing alarms, whatever state their resource is in.
CONFIGURATION = {"LAMBDA_RUNTIME", "LAMBDA_TRACING", "LOG_RETENTION", "SQS_DLQ", "ECS_INSIGHTS", "ECS_NO_LOGS", "S3_LIFECYCLE",
                 "LAMBDA_PC_UNUSED", "TAG_MISSING", "EVENTS_TARGET_NO_DLQ", "CONNECT_FLOW_LOGS", "STREAM_NO_FAILURE_HANDLING",
                 "S3_LIFECYCLE_GAPS", "CLOUDTRAIL_DUPLICATE", "APIGW_CACHE_UNUSED", "DDB_CAPACITY_UNUSED", "KINESIS_SHARDS_UNUSED"}
# Cleanup candidates: nothing would break if they went.
WASTE = {"IDLE", "ELB_NO_TARGETS", "ALARM_ORPHANED"}
# Alarm dimensions naming a resource this review lists, by the namespace that uses them; the listing that proves it gone.
ALARM_TARGETS = {("AWS/Lambda", "FunctionName"): ("lambda", "list_functions"), ("AWS/SQS", "QueueName"): ("sqs", "list_queues"),
                 ("AWS/ApplicationELB", "LoadBalancer"): ("elbv2", "describe_load_balancers"),
                 ("AWS/NetworkELB", "LoadBalancer"): ("elbv2", "describe_load_balancers"),
                 ("AWS/States", "StateMachineArn"): ("stepfunctions", "list_state_machines"),
                 ("AWS/ApiGateway", "ApiName"): ("apigateway", "get_rest_apis"), ("AWS/ApiGateway", "ApiId"): ("apigatewayv2", "get_apis"),
                 ("AWS/DynamoDB", "TableName"): ("dynamodb", "list_tables"), ("AWS/SNS", "TopicName"): ("sns", "list_topics"),
                 ("AWS/Kinesis", "StreamName"): ("kinesis", "list_streams"),
                 ("AWS/NATGateway", "NatGatewayId"): ("ec2", "describe_nat_gateways")}
# What went wrong, as opposed to what is missing: a resource with one of these and a missing alarm is at risk.
FAILURE_RULES = {"LAMBDA_ERRORS", "LAMBDA_THROTTLES", "SQS_MESSAGE_AGE", "DLQ_HAS_MESSAGES", "ECS_UNSTABLE",
                 "ELB_NO_HEALTHY_TARGET", "EVENTS_FAILED", "CONNECT_FAILURES", "SFN_FAILED", "APIGW_5XX", "STREAM_ITERATOR_AGE"}
CONSEQUENCES = {
    ("sns", "list_subscriptions_by_topic"): "Alarm chains end at the topic: whether anyone receives an alarm is UNVERIFIED.",
    ("sns", "list_topics"): "Alarm chains end at the topic: whether anyone receives an alarm is UNVERIFIED.",
    ("cloudformation", "describe_stacks"): "Stack membership only from aws:cloudformation:stack-name tags, which CloudFormation does not add to every type (not to SQS queues): an IDLE finding may be in a stack.",
    ("apigateway", "get_rest_apis"): "REST APIs not reviewed: their 5xx errors and alarms unknown.",
    ("apigatewayv2", "get_apis"): "HTTP APIs not reviewed: their 5xx errors and alarms unknown.",
    ("stepfunctions", "list_state_machines"): "Step Functions not reviewed: failed executions and their alarms unknown.",
    ("dynamodb", "list_tables"): "DynamoDB tables not reviewed.",
    ("cloudtrail", "describe_trails"): "Unknown whether CloudTrail history older than 90 days is kept anywhere.",
    ("cloudtrail", "lookup_events"): "No creators from CloudTrail: owners from tags and stacks only.",
    ("config", "describe_configuration_recorder_status"): "AWS Config findings not read.",
    ("securityhub", "get_enabled_standards"): "Security Hub findings not read.",
    ("resourcegroupstaggingapi", "get_resources"): "No tags: owners from CloudTrail only, stack membership unknown, idle never claimed.",
    ("cloudwatch", "describe_alarms"): "Alarms unknown: every observability finding is UNVERIFIED.",
    ("cloudwatch", "get_metric_data"): "Traffic unknown: live, failing and idle cannot be judged.",
    ("lambda", "list_functions"): "Lambda not reviewed.",
    ("lambda", "get_policy"): "Lambda triggers from resource policies unknown: idle never claimed for functions.",
    ("lambda", "list_event_source_mappings"): "Queue and stream triggers unknown: idle never claimed.",
    ("lambda", "list_function_event_invoke_configs"): "On-failure destinations unknown: async findings may be false.",
    ("sqs", "list_queues"): "SQS not reviewed.",
    ("sqs", "get_queue_attributes"): "Queue redrive and depth unknown.",
    ("logs", "describe_log_groups"): "Log retention not reviewed.",
    ("events", "list_rules"): "EventBridge rules not reviewed; their triggers unknown: idle never claimed.",
    ("events", "list_targets_by_rule"): "EventBridge targets and their dead-letter queues unknown: idle never claimed.",
    ("connect", "list_instances"): "Amazon Connect instances not reviewed.",
    ("connect", "list_instance_attributes"): "Whether contact flow logs are on is unknown.",
    ("cloudwatch", "list_metrics"): "Contact flow errors unknown.",
    ("scheduler", "list_schedules"): "Scheduler triggers unknown: idle never claimed.",
    ("pipes", "list_pipes"): "Pipes unknown: idle never claimed.",
    ("s3", "list_buckets"): "S3 not reviewed.",
    ("s3", "get_bucket_location"): "Buckets whose region is unknown are not reviewed.",
    ("s3", "get_bucket_lifecycle_configuration"): "Lifecycle rules not reviewed.",
    ("s3", "get_bucket_notification_configuration"): "S3 triggers unknown.",
    ("ecs", "list_clusters"): "ECS not reviewed.",
    ("ecs", "describe_services"): "ECS services not reviewed.",
    ("ecs", "describe_task_definition"): "Container log drivers not reviewed.",
    ("lambda", "list_provisioned_concurrency_configs"): "Provisioned concurrency not reviewed.",
    ("elbv2", "describe_load_balancers"): "Load balancers not reviewed.",
    ("elbv2", "describe_target_groups"): "Load balancer targets unknown: their workloads are incomplete.",
    ("elbv2", "describe_target_health"): "Load balancer target health unknown.",
    ("ec2", "describe_instances"): "EC2 instances not reviewed.",
    ("ec2", "describe_volumes"): "Unattached EBS volumes not reviewed.",
    ("ec2", "describe_addresses"): "Unused Elastic IPs not reviewed.",
    ("ec2", "describe_nat_gateways"): "Idle NAT gateways not reviewed; alarms on deleted ones not found.",
    ("ec2", "describe_vpc_endpoints"): "Idle interface endpoints not reviewed.",
    ("cloudtrail", "get_event_selectors"): "Whether two trails record the same management events, billed twice, is unknown.",
    ("cloudtrail", "get_trail_status"): "Whether two trails record the same management events, billed twice, is unknown.",
    ("apigateway", "get_stages"): "REST API stage caches not reviewed.",
    ("dynamodb", "describe_table"): "Provisioned table capacity not reviewed.",
    ("kinesis", "list_streams"): "Kinesis streams not reviewed.",
    ("kinesis", "describe_stream_summary"): "Stream shard counts unknown: unused shards not reviewed.",
    ("cost-optimization-hub", "list_enrollment_statuses"): "Savings recommendations unknown.",
    ("cost-optimization-hub", "list_recommendations"): "Savings recommendations unknown.",
    ("ce", "get_cost_and_usage"): "Spend by service unknown.",
}
# Prowler checks this review answers with its own rule (coverage.md says where they differ): not shown twice.
PROWLER_COVERED = {"awslambda_function_no_dead_letter_queue", "awslambda_function_using_supported_runtimes",
                   "cloudwatch_log_group_retention_policy_specific_days_enabled", "s3_bucket_lifecycle_enabled",
                   "ecs_cluster_container_insights_enabled", "cloudwatch_alarm_actions_alarm_state_configured",
                   "ecs_task_definitions_logging_enabled"}
SEVERITIES = ("Critical", "High", "Medium", "Low", "Informational")
TRIGGER_CALLS = (("lambda", "get_policy"), ("lambda", "list_event_source_mappings"), ("events", "list_targets_by_rule"),
                 ("events", "list_rules"), ("scheduler", "list_schedules"), ("pipes", "list_pipes"),
                 ("resourcegroupstaggingapi", "get_resources"), ("cloudwatch", "get_metric_data"))

Result = namedtuple("Result", "id root status detail fix findings")


class Snapshot:
    def __init__(self, data):
        self.data = data
        self.account, self.region = data["account"], data["region"]
        self.collected_at = datetime.fromisoformat(data["collected_at"])
        self.today = self.collected_at.date()
        self.calls = data["calls"]

    def find(self, service, operation, **params):
        return [c for c in self.calls if c["service"] == service and c["operation"] == operation
                and all(c["params"].get(k) == v for k, v in params.items())]

    def items(self, service, operation, key, **params):
        return [item for call in self.find(service, operation, **params) if call["status"] == "ok"
                for page in call["pages"] for item in page.get(key, [])]

    def page(self, service, operation, **params):
        """(status, first page) of the single matching call."""
        calls = self.find(service, operation, **params)
        if not calls:
            return "missing", {}
        return calls[0]["status"], (calls[0]["pages"][0] if calls[0]["pages"] else {})

    def blind(self, service, operation):
        return any(c["status"] in ("denied", "error") for c in self.find(service, operation))


def plural(n, word):
    return f"{n} {word if n == 1 else word + 's'}"


def named(item, key):
    """An EC2 resource's Name tag, else its ID."""
    return next((t["Value"] for t in item.get("Tags", []) if t.get("Key") == "Name" and t.get("Value")), item[key])


def person(username, identity):
    """Could this CloudTrail caller be someone to ask? Not an AWS service, a service-linked role or an EC2 instance
    acting through its instance profile (its session name is the instance ID)."""
    return not (identity.get("type") == "AWSService" or identity.get("invokedBy", "").endswith("amazonaws.com")
                or "AWSServiceRoleFor" in json.dumps(identity) or re.fullmatch(r"i-[0-9a-f]{8,17}", username or ""))


def to_dt(value):
    if value is None:
        return None
    if isinstance(value, (int, float)):
        return datetime.fromtimestamp(value / 1000 if value > 1e11 else value, timezone.utc)
    text = str(value).replace("Z", "+00:00")
    if re.match(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d+\+\d{4}$", text):
        text = text[:-2] + ":" + text[-2:]
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


class Review:
    def __init__(self, snapshot):
        self.s = snapshot
        self.cli = f"--region {snapshot.region}"
        self.resources = {}
        self.edges = []
        self.metrics = self.load_metrics()
        self.tags = self.load_tags()
        self.creators = self.load_creators()
        self.alarms = self.load_alarms()
        self.parents = self.load_composites()
        self.alarm_rules = self.load_alarm_rules()
        self.subscriptions = self.load_subscriptions()
        self.task_definitions = {c["params"]["taskDefinition"]: c["pages"][0].get("taskDefinition", {})
                                 for c in self.s.find("ecs", "describe_task_definition") if c["status"] == "ok" and c["pages"]}
        self.load_resources()
        self.stacks = self.load_stacks()
        self.load_edges()

    # ---------- raw data ----------
    def load_metrics(self):
        if self.s.blind("cloudwatch", "get_metric_data") or not self.s.find("cloudwatch", "get_metric_data"):
            return None
        series = {}
        for result in self.s.items("cloudwatch", "get_metric_data", "MetricDataResults"):
            series.setdefault(result["Label"], []).extend(result.get("Values", []))
        return series

    def metric(self, namespace, name, stat, resource):
        if self.metrics is None:
            return None
        return self.metrics.get(f"{namespace}|{name}|{stat}|{resource}", [])

    def daily(self, namespace, name, stat, resource):
        """Values keyed by day, to compare metrics on the same day."""
        if self.metrics is None:
            return None
        label = f"{namespace}|{name}|{stat}|{resource}"
        out = {}
        for result in self.s.items("cloudwatch", "get_metric_data", "MetricDataResults"):
            if result["Label"] == label:
                out.update(zip(result.get("Timestamps", []), result.get("Values", [])))
        return out

    def load_tags(self):
        tags = {}
        for mapping in self.s.items("resourcegroupstaggingapi", "get_resources", "ResourceTagMappingList"):
            tags[mapping["ResourceARN"]] = {t["Key"]: t["Value"] for t in mapping.get("Tags", [])}
        return tags

    def load_creators(self):
        creators = {}
        keys = ("functionName", "queueName", "bucketName", "clusterName", "serviceName", "logGroupName", "name")
        for event in self.s.items("cloudtrail", "lookup_events", "Events"):
            names = {r.get("ResourceName", "") for r in event.get("Resources", [])}
            try:
                full = json.loads(event.get("CloudTrailEvent", "{}"))
            except ValueError:
                full = {}
            if not person(event.get("Username", ""), full.get("userIdentity") or {}):
                continue
            params = full.get("requestParameters") or {}
            names |= {str(params[k]) for k in keys if params.get(k)}
            when = str(event.get("EventTime", ""))
            for name in names - {""}:
                # an ARN or queue URL also counts under its short name; plain names (log groups) stay whole
                short = name.rsplit(":", 1)[-1].rsplit("/", 1)[-1] if name.startswith(("arn:", "https://")) else name
                for key in {name, short}:
                    if key not in creators or when < creators[key][1]:
                        creators[key] = (event.get("Username") or "unknown", when)
        return creators

    def load_alarms(self):
        if self.s.blind("cloudwatch", "describe_alarms") or not self.s.find("cloudwatch", "describe_alarms"):
            return None
        alarms = []
        for alarm in self.s.items("cloudwatch", "describe_alarms", "MetricAlarms"):
            dims = {(d["Name"], d["Value"]) for d in alarm.get("Dimensions", [])}
            for query in alarm.get("Metrics", []):
                dims |= {(d["Name"], d["Value"]) for d in query.get("MetricStat", {}).get("Metric", {}).get("Dimensions", [])}
            watched = {alarm.get("MetricName")} | {q.get("MetricStat", {}).get("Metric", {}).get("MetricName")
                                                    for q in alarm.get("Metrics", [])}
            alarms.append({**alarm, "dims": dims, "watches": watched - {None}})
        return sorted(alarms, key=lambda a: a["AlarmName"])

    def load_composites(self):
        """Child alarm name -> composite alarms whose rule fires on it, nested composites included."""
        composites = self.s.items("cloudwatch", "describe_alarms", "CompositeAlarms")
        children = {c["AlarmName"]: {ref.rsplit(":alarm:", 1)[-1] for negated, ref in
                                     re.findall(r'(NOT\s*\(?\s*)?\bALARM\(\s*"?([^")]+?)"?\s*\)', c.get("AlarmRule", ""))
                                     if not negated}  # NOT ALARM(x) fires while x is fine
                    for c in composites}
        by_name = {c["AlarmName"]: c for c in composites}
        parents = {}
        for composite, names in children.items():
            for name in names:
                parents.setdefault(name, []).append(by_name[composite])
        return parents

    def load_alarm_rules(self):
        """Enabled EventBridge rules with a target that take CloudWatch alarm state changes, with the alarm names or
        ARNs they match (None: every alarm). PagerDuty, Opsgenie and Chatbot are often wired this way."""
        out = []
        for rule in self.s.items("events", "list_rules", "Rules"):
            try:
                pattern = json.loads(rule.get("EventPattern") or "{}")
            except ValueError:
                continue
            if (rule.get("State") != "ENABLED" or "aws.cloudwatch" not in pattern.get("source", [])
                    or "CloudWatch Alarm State Change" not in pattern.get("detail-type", [])
                    or not self.s.items("events", "list_targets_by_rule", "Targets", Rule=rule["Name"])):
                continue
            names = pattern.get("detail", {}).get("alarmName") or pattern.get("resources")
            out.append((rule["Name"], names))
        return out

    def alarm_rule(self, alarm):
        """The first EventBridge rule that takes this alarm's state changes, or None."""
        for rule, names in self.alarm_rules:
            if names is None:
                return rule
            for wanted in names:
                if wanted in (alarm["AlarmName"], alarm.get("AlarmArn")):
                    return rule
                if isinstance(wanted, dict) and "prefix" in wanted and alarm["AlarmName"].startswith(wanted["prefix"]):
                    return rule
                if isinstance(wanted, dict) and "prefix" not in wanted:
                    return rule  # an operator this does not evaluate: count the route rather than claim nobody is told
        return None

    def routes(self, alarm):
        """(action, via) for the alarm's own actions and those of composite alarms built on it."""
        own = [(a, alarm["AlarmName"]) for a in (alarm.get("AlarmActions", []) if alarm.get("ActionsEnabled", True) else [])]
        seen, todo, inherited = set(), list(self.parents.get(alarm["AlarmName"], [])), []
        while todo:
            parent = todo.pop()
            if parent["AlarmName"] in seen:
                continue
            seen.add(parent["AlarmName"])
            if parent.get("ActionsEnabled", True):
                inherited += [(a, f"{alarm['AlarmName']} (in composite {parent['AlarmName']})") for a in parent.get("AlarmActions", [])]
            todo += self.parents.get(parent["AlarmName"], [])
        return own + sorted(inherited)

    def load_subscriptions(self):
        subs = {}
        for call in self.s.find("sns", "list_subscriptions_by_topic"):
            topic = call["params"]["TopicArn"]
            if call["status"] == "ok":
                subs[topic] = [s for p in call["pages"] for s in p.get("Subscriptions", [])]
            else:
                subs[topic] = None
        return subs

    # ---------- resources and edges ----------
    def add(self, arn, kind, name, raw, created=None, changed=None):
        self.resources[arn] = {"arn": arn, "type": kind, "name": name, "raw": raw,
                               "created": created, "changed": changed or created}

    def load_resources(self):
        for fn in self.s.items("lambda", "list_functions", "Functions"):
            self.add(fn["FunctionArn"], "function", fn["FunctionName"], fn, changed=to_dt(fn.get("LastModified")))
        for call in self.s.find("sqs", "get_queue_attributes"):
            if call["status"] != "ok":
                continue
            attrs = call["pages"][0].get("Attributes", {})
            url = call["params"]["QueueUrl"]
            self.add(attrs.get("QueueArn", url), "queue", url.rsplit("/", 1)[-1], {**attrs, "QueueUrl": url},
                     to_dt(int(attrs["CreatedTimestamp"])) if attrs.get("CreatedTimestamp") else None,
                     to_dt(int(attrs["LastModifiedTimestamp"])) if attrs.get("LastModifiedTimestamp") else None)
        for topic in self.s.items("sns", "list_topics", "Topics"):
            self.add(topic["TopicArn"], "topic", topic["TopicArn"].rsplit(":", 1)[-1], topic)
        for group in self.s.items("logs", "describe_log_groups", "logGroups"):
            arn = group.get("arn", "").removesuffix(":*")
            self.add(arn, "log_group", group["logGroupName"], group, to_dt(group.get("creationTime")))
        listed = {b["Name"]: b for b in self.s.items("s3", "list_buckets", "Buckets")}
        for call in self.s.find("s3", "get_bucket_versioning"):
            name = call["params"]["Bucket"]
            self.add(f"arn:aws:s3:::{name}", "bucket", name, listed.get(name, {}), to_dt(listed.get(name, {}).get("CreationDate")))
        for rule in self.s.items("events", "list_rules", "Rules"):
            if not rule.get("ManagedBy"):  # created and kept by another AWS service
                self.add(rule["Arn"], "event_rule", rule["Name"], rule)
        for machine in self.s.items("stepfunctions", "list_state_machines", "stateMachines"):
            self.add(machine["stateMachineArn"], "state_machine", machine["name"], machine, to_dt(machine.get("creationDate")))
        api_prefix = f"arn:aws:apigateway:{self.s.region}::"
        for api in self.s.items("apigateway", "get_rest_apis", "items"):
            self.add(f"{api_prefix}/restapis/{api['id']}", "api", api["name"], {**api, "kind": "rest"}, to_dt(api.get("createdDate")))
        for api in self.s.items("apigatewayv2", "get_apis", "Items"):
            if api.get("ProtocolType") == "HTTP":
                self.add(f"{api_prefix}/apis/{api['ApiId']}", "api", api["Name"], {**api, "id": api["ApiId"], "kind": "http"},
                         to_dt(api.get("CreatedDate")))
        for instance in self.s.items("connect", "list_instances", "InstanceSummaryList"):
            self.add(instance["Arn"], "connect_instance", instance.get("InstanceAlias") or instance["Id"], instance,
                     to_dt(instance.get("CreatedTime")))
        for cluster in self.s.items("ecs", "describe_clusters", "clusters"):
            self.add(cluster["clusterArn"], "cluster", cluster["clusterName"], cluster)
        for lb in self.s.items("elbv2", "describe_load_balancers", "LoadBalancers"):
            self.add(lb["LoadBalancerArn"], "load_balancer", lb["LoadBalancerName"], lb, to_dt(lb.get("CreatedTime")))
        prefix = f"arn:aws:ec2:{self.s.region}:{self.s.account}"
        for reservation in self.s.items("ec2", "describe_instances", "Reservations"):
            for instance in reservation.get("Instances", []):
                self.add(f"{prefix}:instance/{instance['InstanceId']}", "instance", named(instance, "InstanceId"), instance,
                         to_dt(instance.get("LaunchTime")))
        for volume in self.s.items("ec2", "describe_volumes", "Volumes"):
            self.add(f"{prefix}:volume/{volume['VolumeId']}", "volume", named(volume, "VolumeId"), volume, to_dt(volume.get("CreateTime")))
        for address in self.s.items("ec2", "describe_addresses", "Addresses"):
            if address.get("AllocationId"):
                name = named(address, "AllocationId")  # an owner knows the address, not its allocation ID
                self.add(f"{prefix}:elastic-ip/{address['AllocationId']}", "address",
                         address.get("PublicIp", name) if name == address["AllocationId"] else name, address)
        for call in self.s.find("dynamodb", "describe_table"):
            table = call["pages"][0].get("Table", {}) if call["status"] == "ok" and call["pages"] else {}
            if table.get("TableArn"):
                self.add(table["TableArn"], "table", table["TableName"], table, to_dt(table.get("CreationDateTime")))
        for call in self.s.find("kinesis", "describe_stream_summary"):
            stream = call["pages"][0].get("StreamDescriptionSummary", {}) if call["status"] == "ok" and call["pages"] else {}
            if stream.get("StreamARN"):
                self.add(stream["StreamARN"], "stream", stream["StreamName"], stream, to_dt(stream.get("StreamCreationTimestamp")))
        for gateway in self.s.items("ec2", "describe_nat_gateways", "NatGateways"):
            if gateway.get("State") == "available":
                self.add(f"{prefix}:natgateway/{gateway['NatGatewayId']}", "nat_gateway", named(gateway, "NatGatewayId"), gateway,
                         to_dt(gateway.get("CreateTime")))
        for endpoint in self.s.items("ec2", "describe_vpc_endpoints", "VpcEndpoints"):
            if endpoint.get("VpcEndpointType") == "Interface" and endpoint.get("State", "").lower() == "available":
                self.add(f"{prefix}:vpc-endpoint/{endpoint['VpcEndpointId']}", "vpc_endpoint", named(endpoint, "VpcEndpointId"),
                         endpoint, to_dt(endpoint.get("CreationTimestamp")))
        for service in self.s.items("ecs", "describe_services", "services"):
            updated = max([to_dt(d.get("updatedAt")) for d in service.get("deployments", []) if d.get("updatedAt")] or [None],
                          key=lambda d: d or datetime.min.replace(tzinfo=timezone.utc))
            self.add(service["serviceArn"], "service", service["serviceName"], service, to_dt(service.get("createdAt")), updated)

    def load_stacks(self):
        """ARN -> stack name, from stack resources when readable, else from aws:cloudformation tags.
        CloudFormation does not tag every type (SQS queues get no aws:cloudformation tags)."""
        stacks = {arn: t["aws:cloudformation:stack-name"] for arn, t in self.tags.items() if t.get("aws:cloudformation:stack-name")}
        keys = {}
        for res in self.resources.values():
            for key in (res["arn"], res["name"], res["raw"].get("QueueUrl")):
                if key:
                    keys.setdefault(key, res["arn"])
        for call in self.s.find("cloudformation", "list_stack_resources"):
            for item in self.s.items("cloudformation", "list_stack_resources", "StackResourceSummaries", **call["params"]):
                arn = keys.get(item.get("PhysicalResourceId", ""))
                if arn:
                    stacks[arn] = call["params"]["StackName"]
        return stacks

    def arn_of(self, kind, name):
        return next((r["arn"] for r in self.resources.values() if r["type"] == kind and r["name"] == name), None)

    def by_arn(self, arn):
        if not arn:
            return None
        if arn in self.resources:
            return arn
        parts = arn.split(":")
        if len(parts) == 8 and parts[2] == "lambda":  # qualified function ARN
            return ":".join(parts[:7]) if ":".join(parts[:7]) in self.resources else None
        return None

    def edge(self, src, dst, kind):
        self.edges.append((src, dst, kind))

    def load_edges(self):
        apis = {r["raw"]["id"]: r["arn"] for r in self.resources.values() if r["type"] == "api"}
        for mapping in self.s.items("lambda", "list_event_source_mappings", "EventSourceMappings"):
            self.edge(mapping.get("EventSourceArn"), self.by_arn(mapping.get("FunctionArn")) or mapping.get("FunctionArn"), "triggers")
        for call in self.s.find("lambda", "get_policy"):
            if call["status"] != "ok":
                continue
            fn = self.arn_of("function", call["params"]["FunctionName"])
            for statement in json.loads(call["pages"][0].get("Policy", "{}")).get("Statement", []):
                principal = statement.get("Principal", {})
                principal = principal.get("Service") or principal.get("AWS") if isinstance(principal, dict) else principal
                source = (statement.get("Condition", {}).get("ArnLike", {}).get("AWS:SourceArn")
                          or statement.get("Condition", {}).get("ArnEquals", {}).get("AWS:SourceArn"))
                if source and source.startswith("arn:aws:execute-api:"):
                    source = apis.get(source.split(":")[5].split("/")[0], source)
                self.edge(source or f"principal:{principal}", fn, f"invokes ({principal})")
        for call in self.s.find("lambda", "list_function_event_invoke_configs"):
            fn = self.arn_of("function", call["params"]["FunctionName"])
            for config in self.s.items("lambda", "list_function_event_invoke_configs", "FunctionEventInvokeConfigs",
                                       FunctionName=call["params"]["FunctionName"]):
                for outcome in ("OnFailure", "OnSuccess"):
                    target = config.get("DestinationConfig", {}).get(outcome, {}).get("Destination")
                    if target:
                        self.edge(fn, target, f"destination {outcome}")
        for res in list(self.resources.values()):
            raw = res["raw"]
            if res["type"] == "function" and raw.get("DeadLetterConfig", {}).get("TargetArn"):
                self.edge(res["arn"], raw["DeadLetterConfig"]["TargetArn"], "dead-letter")
            if res["type"] == "queue" and raw.get("RedrivePolicy"):
                self.edge(res["arn"], json.loads(raw["RedrivePolicy"]).get("deadLetterTargetArn"), "dead-letter")
            if res["type"] == "service":
                self.edge(res["arn"], raw.get("clusterArn"), "runs in")
            if res["type"] == "log_group" and res["name"].startswith("/aws/lambda/"):
                fn = self.arn_of("function", res["name"].removeprefix("/aws/lambda/"))
                if fn:
                    self.edge(fn, res["arn"], "logs to")
        rule_arns = {r["name"]: r["arn"] for r in self.resources.values() if r["type"] == "event_rule"}
        for call in self.s.find("events", "list_targets_by_rule"):
            rule = call["params"]["Rule"]
            source = rule_arns.get(rule, f"rule:{rule}")
            for target in self.s.items("events", "list_targets_by_rule", "Targets", Rule=rule):
                self.edge(source, self.by_arn(target["Arn"]) or target["Arn"], "triggers")
                if target.get("DeadLetterConfig", {}).get("Arn"):
                    self.edge(source, target["DeadLetterConfig"]["Arn"], "dead-letter")
        for schedule in self.s.items("scheduler", "list_schedules", "Schedules"):
            target = schedule.get("Target", {}).get("Arn")
            self.edge(f"schedule:{schedule['Name']}", self.by_arn(target) or target, "triggers")
        for pipe in self.s.items("pipes", "list_pipes", "Pipes"):
            self.edge(pipe.get("Source"), pipe.get("Target"), "pipe")
        for call in self.s.find("s3", "get_bucket_notification_configuration"):
            if call["status"] != "ok":
                continue
            bucket = f"arn:aws:s3:::{call['params']['Bucket']}"
            page = call["pages"][0]
            for key, field in (("LambdaFunctionConfigurations", "LambdaFunctionArn"), ("QueueConfigurations", "QueueArn"),
                               ("TopicConfigurations", "TopicArn")):
                for config in page.get(key, []):
                    self.edge(bucket, self.by_arn(config[field]) or config[field], "notifies")
            if page.get("EventBridgeConfiguration") is not None:
                self.edge(bucket, "eventbridge", "notifies")
        for topic, subs in self.subscriptions.items():
            for sub in subs or []:
                if sub.get("Protocol") in ("lambda", "sqs"):
                    self.edge(topic, self.by_arn(sub["Endpoint"]) or sub["Endpoint"], "subscription")
        prefix = f"arn:aws:ec2:{self.s.region}:{self.s.account}"
        groups = {g["TargetGroupArn"]: g for g in self.s.items("elbv2", "describe_target_groups", "TargetGroups")}
        for arn, group in sorted(groups.items()):
            for target in self.s.items("elbv2", "describe_target_health", "TargetHealthDescriptions", TargetGroupArn=arn):
                ref = target["Target"]["Id"]
                ref = f"{prefix}:instance/{ref}" if group.get("TargetType") == "instance" else self.by_arn(ref) or ref
                for lb in group.get("LoadBalancerArns", []):
                    self.edge(lb, ref, "routes to")
        for res in self.by_type("service"):
            for binding in res["raw"].get("loadBalancers", []):
                for lb in groups.get(binding.get("targetGroupArn"), {}).get("LoadBalancerArns", []):
                    self.edge(lb, res["arn"], "routes to")
        for res in self.by_type("volume"):
            for attachment in res["raw"].get("Attachments", []):
                self.edge(res["arn"], f"{prefix}:instance/{attachment['InstanceId']}", "attached to")
        for res in self.by_type("address"):
            if res["raw"].get("InstanceId"):
                self.edge(res["arn"], f"{prefix}:instance/{res['raw']['InstanceId']}", "attached to")
        for alarm in self.alarms or []:
            for action in alarm.get("AlarmActions", []):
                self.edge(alarm["AlarmArn"], action, "alarm action")

    def inbound(self, arn):
        return [e for e in self.edges if e[1] == arn and e[2] not in ("logs to",)]

    def touching(self, arn):
        return [e for e in self.edges if arn in (e[0], e[1]) and e[2] not in ("logs to", "runs in", "alarm action")]

    # ---------- owners, workloads, state ----------
    def managed(self, res):
        """Created and maintained by an AWS service (Quick Setup, Control Tower, canaries…): the account cannot fix it."""
        return any(p.search(name) for p in AWS_MANAGED for name in (res["name"], self.stacks.get(res["arn"], "")))

    def owner(self, res):
        if res.get("type") == "log_group" and res["name"].startswith("/aws/lambda/"):
            function = res["name"].removeprefix("/aws/lambda/")
            fn = self.arn_of("function", function)
            if fn:  # Lambda creates its log group under the function's role: the function's owner owns it
                return self.owner(self.resources[fn])
            if function in self.creators:  # the function is gone; whoever created it
                return self.creators[function][0], f"CloudTrail create {self.creators[function][1][:10]} (of the function)"
        tags = self.tags.get(res["arn"], {})
        lowered = {k.lower(): v for k, v in tags.items()}
        for key in OWNER_TAGS:
            if lowered.get(key):
                return lowered[key], f"tag {key}"
        if self.stacks.get(res["arn"]):
            return f"stack {self.stacks[res['arn']]}", "CloudFormation stack"
        if self.managed(res):
            return "AWS (service-created)", "AWS-managed name"
        creator = self.creators.get(res["name"])
        if creator:
            return creator[0], f"CloudTrail create {creator[1][:10]}"
        return "unknown", next((hint for pattern, hint in NAME_HINTS if pattern.search(res["name"])), "")

    def series(self, namespace, name, stat, resource):
        """One value per UTC day of the window, oldest first; days without data are 0."""
        values = {}
        for day, value in (self.daily(namespace, name, stat, resource) or {}).items():
            when = to_dt(day)
            if when:
                key = when.astimezone(timezone.utc).date()
                values[key] = max(values.get(key, 0), value) if stat == "Maximum" else values.get(key, 0) + value
        days = self.s.data.get("window_days", 90)
        return [round(values.get(self.s.today - timedelta(days=days - 1 - i), 0), 3) for i in range(days)]

    def workloads(self):
        parent = {}

        def find(x):
            parent.setdefault(x, x)
            while parent[x] != x:
                parent[x] = parent[parent[x]]
                x = parent[x]
            return x

        fronts = {}
        for src, dst, kind in self.edges:
            if kind == "routes to" and dst in self.resources:
                fronts.setdefault(src, set()).add(dst)
        for src, dst, kind in self.edges:
            if kind == "routes to" and len(fronts.get(src, ())) > 1:
                continue  # shared: it joins none of them, as reach_from does for a scope
            if kind != "alarm action" and src in self.resources and dst in self.resources:
                parent[find(src)] = find(dst)
        stacks = {}
        for arn, stack in sorted(self.stacks.items()):
            if arn in self.resources:
                stacks.setdefault(stack, []).append(arn)
        for members in stacks.values():
            for arn in members[1:]:
                parent[find(arn)] = find(members[0])
        groups = {}
        for arn in self.resources:
            groups.setdefault(find(arn), []).append(arn)
        label = {}
        for members in groups.values():
            stack = sorted({self.stacks.get(a) for a in members} - {None})
            project = sorted({v for a in members for k, v in self.tags.get(a, {}).items() if k.lower() == "project"})
            names = sorted((NAME_RANK.get(self.resources[a]["type"], len(NAME_RANK)), self.resources[a]["name"]) for a in members)
            name = (stack or project or [n for _, n in names])[0]
            for arn in members:
                label[arn] = name if len(members) > 1 or stack or project else ""
        return label

    def silent(self, alarm, traffic):
        """Why an alarm cannot fire: no data for a week although its resource had traffic since ('' if it can)."""
        since = to_dt(alarm.get("StateUpdatedTimestamp"))
        if alarm.get("StateValue") != "INSUFFICIENT_DATA" or not traffic or not since:
            return ""
        if since > self.s.collected_at - timedelta(days=SILENT_DAYS):
            return ""
        ran = sum(v for day, v in traffic.items() if (to_dt(day) or since) > since)
        return (f"alarm {alarm['AlarmName']} has had no data since {since:%Y-%m-%d} although the function ran: "
                "its metric or dimensions match nothing") if ran else ""

    def reach(self, matching, metric=None, traffic=None):
        """Does an alarm on this resource reach anyone? (True | False | None, why).
        metric: only alarms watching it (or one of a tuple of them) count. traffic: daily values, to catch alarms that
        never get data."""
        if self.alarms is None:
            return None, "alarms could not be read"
        wanted = {metric} if isinstance(metric, str) else set(metric or ())
        alarms = [a for a in self.alarms if matching(a["dims"])]
        if not alarms:
            return False, "no alarm"
        if wanted and not any(wanted & a["watches"] for a in alarms):
            return False, (f"no alarm on {' or '.join(sorted(wanted))}; alarms watch "
                           f"{', '.join(sorted({m for a in alarms for m in a['watches']}))} only")
        why, unknown = [], False
        for alarm in alarms:
            if wanted and not wanted & alarm["watches"]:
                continue
            silent = self.silent(alarm, traffic)
            if silent:
                why.append(silent)
                continue
            actions = self.routes(alarm)
            rule = self.alarm_rule(alarm)
            if not actions and not rule:
                why.append(f"alarm {alarm['AlarmName']} has no action")
                continue
            for action, via in actions:
                if ":sns:" not in action:
                    return True, f"alarm {via} acts on {action.split(':')[2]}"
                subs = self.subscriptions.get(action)
                if subs is None:
                    # SNS delivers only to confirmed subscribers, so deliveries settle what the denied list cannot
                    topic = action.rsplit(":", 1)[-1]
                    delivered, failed = self.deliveries(topic)
                    if delivered:
                        return True, (f"alarm {via} → {topic} (subscribers cannot be read, but the topic "
                                      f"delivered {delivered:,.0f} notification(s) in the window, from any alarm: "
                                      "delivery for this failure is not verified)")
                    if failed:
                        why.append(f"alarm {via} notifies {topic}, whose {failed:,.0f} deliveries in the "
                                   "window all failed")
                        continue
                    unknown = True
                    continue
                confirmed = [s for s in subs if s.get("SubscriptionArn", "").startswith("arn:")]
                if confirmed:
                    topic = action.rsplit(":", 1)[-1]
                    delivered, failed = self.deliveries(topic)
                    if failed and not delivered:
                        why.append(f"alarm {via} notifies {topic}, whose {failed:,.0f} deliveries in the window "
                                   "all failed")
                        continue
                    seen = ("deliveries not read" if delivered is None else
                            f"the topic delivered {delivered:,.0f} notification(s) in the window, from any alarm: "
                            "delivery for this failure is not verified" if delivered else
                            "no delivery from the topic in the window: check the alarm fired")
                    return True, f"alarm {via} → {topic} ({plural(len(confirmed), 'confirmed subscriber')}; {seen})"
                why.append(f"alarm {via} notifies {action.rsplit(':', 1)[-1]}, which has no confirmed subscriber")
            if rule:
                return True, f"alarm {alarm['AlarmName']} acts on EventBridge rule {rule}, which has a target"
        if unknown:
            return None, "alarm topic subscribers cannot be read"
        return False, "; ".join(why)

    def deliveries(self, topic):
        """(delivered, failed) by the topic over the window; (None, None) when not collected. A route is not a reader:
        only deliveries show a message left AWS, and they count every alarm on the topic."""
        label = f"AWS/SNS|NumberOfNotificationsDelivered|Sum|{topic}"
        if self.metrics is None or label not in self.metrics:
            return None, None
        return sum(self.metrics[label]), sum(self.metric("AWS/SNS", "NumberOfNotificationsFailed", "Sum", topic) or [])

    def async_sources(self, res):
        return [e for e in self.inbound(res["arn"])
                if any(p in e[2] for p in ASYNC_PRINCIPALS) or str(e[0]).startswith(("rule:", "schedule:"))
                or self.resources.get(e[0], {}).get("type") == "event_rule"
                or e[2] in ("subscription", "notifies")]

    def streamed(self, res):
        return any(e[2] == "triggers" and any(k in str(e[0]) for k in (":kinesis:", ":dynamodb:")) for e in self.inbound(res["arn"]))

    def provisioned(self, res):
        """(qualifier, allocated, busiest day's utilisation or None if unknown, $ a month) per provisioned alias or version."""
        out = []
        price = PC_PRICE_GB_SECOND.get((res["raw"].get("Architectures") or ["x86_64"])[0], PC_PRICE_GB_SECOND["x86_64"])
        for config in self.s.items("lambda", "list_provisioned_concurrency_configs", "ProvisionedConcurrencyConfigs",
                                   FunctionName=res["name"]):
            qualifier = config["FunctionArn"].rsplit(":", 1)[-1]
            allocated = config.get("AllocatedProvisionedConcurrentExecutions") or config.get("RequestedProvisionedConcurrentExecutions", 0)
            used = self.metric("AWS/Lambda", "ProvisionedConcurrencyUtilization", "Maximum", f"{res['name']}:{qualifier}")
            cost = allocated * res["raw"].get("MemorySize", 128) / 1024 * SECONDS_A_MONTH * price
            out.append((qualifier, allocated, None if used is None else max(used, default=0.0), round(cost, 2)))
        return sorted(out)

    def recent(self, day):
        """Was this failure day (YYYY-MM-DD…) within RECENT_FAILURE_DAYS of the snapshot?"""
        return bool(day) and date.fromisoformat(day[:10]) >= self.s.today - timedelta(days=RECENT_FAILURE_DAYS)

    def ago(self, day):
        days = (self.s.today - date.fromisoformat(day[:10])).days
        return f"{day[:10]} ({'the snapshot day' if days <= 0 else f'{days} day(s) before the snapshot'})"

    def alarm_query(self, name):
        return (f'aws cloudwatch describe-alarms {self.cli} --query '
                f'"MetricAlarms[?Dimensions[?Value==\'{name}\']].[AlarmName,ActionsEnabled,AlarmActions]"')

    def stats_cmd(self, namespace, metric, stat, dim, value):
        end = self.s.collected_at
        start = (end - timedelta(days=self.s.data.get("window_days", 90) - 1)).replace(hour=0, minute=0, second=0)
        return (f"aws cloudwatch get-metric-statistics {self.cli} --namespace {namespace} --metric-name {metric} "
                f"--dimensions Name={dim},Value={value} --start-time {start:%Y-%m-%dT%H:%M:%SZ} "
                f"--end-time {end:%Y-%m-%dT%H:%M:%SZ} --period 86400 --statistics {stat}")

    # ---------- rules ----------
    def evaluate(self):
        findings, state = [], {}
        blind_triggers = any(self.s.blind(*call) for call in TRIGGER_CALLS)
        stacks_readable = bool(self.s.find("cloudformation", "describe_stacks")) and not self.s.blind("cloudformation", "describe_stacks")
        is_dlq = {e[1] for e in self.edges if e[2] in ("dead-letter", "destination OnFailure")}

        def add(rule, res, detail, repro, status="FAIL", days=(), monthly=0.0, since=""):
            findings.append({"rule": rule, "arn": res["arn"], "name": res["name"], "type": res["type"],
                             "status": status, "detail": detail, "repro": repro, "days": sorted(days),
                             "monthly": round(monthly, 2), **({"since": since} if since else {})})

        def idle(res, traffic, why, repro, monthly=0.0):
            if traffic is None or traffic or blind_triggers or self.touching(res["arn"]):
                return False
            if self.stacks.get(res["arn"]):
                return False
            if not stacks_readable:
                # A stack may still own it, and deleting a stack's resource breaks the stack: report the quiet, advise
                # nothing, and let the resource's other checks run.
                add("IDLE", res, why.removesuffix(", no stack") + "; whether a CloudFormation stack owns it is unknown "
                    "(CloudFormation not readable), so it is not a deletion candidate", repro, status="UNVERIFIED",
                    monthly=monthly)
                return False
            add("IDLE", res, why, repro, monthly=monthly)
            state[res["arn"]] = {"idle": True}
            return True

        for res in self.by_type("function"):
            raw, name = res["raw"], res["name"]
            inv = self.metric("AWS/Lambda", "Invocations", "Sum", name)
            traffic = None if inv is None else sum(inv)
            cfg = f"aws lambda get-function-configuration {self.cli} --function-name {name}"
            provisioned = self.provisioned(res)
            reserved = sum(cost for _, _, _, cost in provisioned)
            if idle(res, traffic, f"0 invocations in {self.s.data.get('window_days', 90)} days, no trigger, no stack"
                    + (f"; provisioned concurrency still billed, about ${reserved:,.2f} a month" if reserved else ""),
                    self.stats_cmd("AWS/Lambda", "Invocations", "Sum", "FunctionName", name), monthly=reserved):
                continue
            for qualifier, allocated, peak, cost in provisioned:
                if peak is not None and peak < PC_UNUSED:
                    add("LAMBDA_PC_UNUSED", res, f"{allocated} provisioned on {qualifier}; busiest day used {peak:.0%}; "
                                                 f"about ${cost:,.2f} a month whether used or not",
                        f"aws lambda get-provisioned-concurrency-config {self.cli} --function-name {name} --qualifier {qualifier}",
                        monthly=cost * (1 - peak))
            live = None if traffic is None else traffic > 0
            failing = False
            errors = self.daily("AWS/Lambda", "Errors", "Sum", name) or {}
            calls = self.daily("AWS/Lambda", "Invocations", "Sum", name) or {}
            bad_days = sorted(day for day, err in errors.items() if err and calls.get(day) and err / calls[day] > ERROR_RATE)
            if bad_days:
                failing = True
                add("LAMBDA_ERRORS", res, f"{plural(int(sum(errors.values())), 'error')} in {plural(int(sum(calls.values())), 'invocation')}; "
                                          f"{len(bad_days)} day(s) above 10 %, first {bad_days[0][:10]}, last {self.ago(bad_days[-1])}",
                    self.stats_cmd("AWS/Lambda", "Errors", "Sum", "FunctionName", name), days={d[:10] for d in bad_days})
            throttled = self.daily("AWS/Lambda", "Throttles", "Sum", name) or {}
            throttles = sum(throttled.values())
            if throttles:
                failing = True
                add("LAMBDA_THROTTLES", res, f"{int(throttles)} throttled invocations, last "
                                             f"{self.ago(max(d for d, v in throttled.items() if v))}",
                    self.stats_cmd("AWS/Lambda", "Throttles", "Sum", "FunctionName", name),
                    days={d[:10] for d, v in throttled.items() if v})
            longest = max(self.metric("AWS/Lambda", "Duration", "Maximum", name) or [0])
            if longest >= TIMEOUT_PRESSURE * raw.get("Timeout", 3) * 1000:
                add("LAMBDA_TIMEOUT_PRESSURE", res, f"longest run {longest / 1000:.1f} s of a {raw.get('Timeout')} s timeout",
                    self.stats_cmd("AWS/Lambda", "Duration", "Maximum", "FunctionName", name))
            observed, why = self.reach(lambda dims, n=name: ("FunctionName", n) in dims, "Errors", calls)
            if live and observed is False:
                add("LAMBDA_NOT_OBSERVED", res, why, self.alarm_query(name))
            runtime = raw.get("Runtime")
            if runtime in RUNTIMES["runtimes"]:
                ends = date.fromisoformat(RUNTIMES["runtimes"][runtime])
                if ends <= self.s.today + timedelta(days=RUNTIME_NOTICE_DAYS):
                    verb = "deprecated" if ends <= self.s.today else "deprecates"
                    add("LAMBDA_RUNTIME", res, f"{runtime} {verb} {ends}", f"{cfg} --query Runtime")
            async_sources = self.async_sources(res)
            has_failure_target = raw.get("DeadLetterConfig", {}).get("TargetArn") or any(
                e[0] == res["arn"] and e[2] == "destination OnFailure" for e in self.edges)
            if async_sources and not has_failure_target:
                add("LAMBDA_ASYNC_FAILURE", res, f"invoked asynchronously by {async_sources[0][0]}; failed events are dropped after retries",
                    f"{cfg} --query DeadLetterConfig && aws lambda list-function-event-invoke-configs {self.cli} --function-name {name}")
            if raw.get("TracingConfig", {}).get("Mode") != "Active":
                add("LAMBDA_TRACING", res, "tracing mode PassThrough", f"{cfg} --query TracingConfig")
            streams = [m for m in self.s.items("lambda", "list_event_source_mappings", "EventSourceMappings")
                       if self.by_arn(m.get("FunctionArn")) == res["arn"] and m.get("State") != "Disabled"
                       and any(k in m.get("EventSourceArn", "") for k in (":kinesis:", ":dynamodb:"))]
            stuck = [m for m in streams if not m.get("DestinationConfig", {}).get("OnFailure", {}).get("Destination")
                     and m.get("MaximumRetryAttempts", -1) == -1 and m.get("MaximumRecordAgeInSeconds", -1) == -1]
            if stuck:
                add("STREAM_NO_FAILURE_HANDLING", res, f"{', '.join(outside_label(m['EventSourceArn']) for m in stuck)}: "
                                                       "unlimited retries, no record age limit, no on-failure destination",
                    f"aws lambda get-event-source-mapping {self.cli} --uuid {stuck[0]['UUID']} "
                    '--query "[MaximumRetryAttempts,MaximumRecordAgeInSeconds,DestinationConfig]"')
            ages = self.daily("AWS/Lambda", "IteratorAge", "Maximum", name) or {}
            behind = sorted(d for d, v in ages.items() if v > STREAM_BEHIND_MS)
            if streams and behind:
                failing = True
                add("STREAM_ITERATOR_AGE", res, f"oldest record read {max(ages.values()) / 3.6e6:.1f} h after it was written; "
                                                f"over {STREAM_BEHIND_MS / 3.6e6:.0f} h on {len(behind)} day(s), "
                                                f"last {self.ago(behind[-1])}",
                    self.stats_cmd("AWS/Lambda", "IteratorAge", "Maximum", "FunctionName", name), days={d[:10] for d in behind})
            last = max([d for d in bad_days] + [d for d, v in throttled.items() if v] + behind, default="")
            state[res["arn"]] = {"live": live, "failing": failing, "now": self.recent(last), "observed": observed,
                                 "route": why if observed else ""}

        for res in self.by_type("state_machine"):
            name, arn = res["name"], res["arn"]
            started = self.metric("AWS/States", "ExecutionsStarted", "Sum", name)
            live = None if started is None else sum(started) > 0
            by_day = {}
            for metric in ("ExecutionsFailed", "ExecutionsTimedOut"):
                for day, value in (self.daily("AWS/States", metric, "Sum", name) or {}).items():
                    if value:
                        by_day[day[:10]] = by_day.get(day[:10], 0) + value
            if by_day:
                days = sorted(by_day)
                add("SFN_FAILED", res, f"{int(sum(by_day.values()))} execution(s) failed or timed out on {len(days)} day(s), "
                                       f"first {days[0]}, last {self.ago(days[-1])}",
                    f"aws stepfunctions list-executions {self.cli} --state-machine-arn {arn} --status-filter FAILED",
                    days=set(days))
            observed, why = self.reach(lambda dims, a=arn: ("StateMachineArn", a) in dims, SFN_ALARM_METRICS)
            if live and observed is False:
                add("SFN_NOT_OBSERVED", res, why, self.alarm_query(arn))
            state[arn] = {"live": live, "failing": bool(by_day), "now": bool(by_day) and self.recent(max(by_day)),
                          "observed": observed, "route": why if observed else ""}

        rest_names = [r["name"] for r in self.by_type("api") if r["raw"]["kind"] == "rest"]
        for res in self.by_type("api"):
            raw, name = res["raw"], res["name"]
            if raw["kind"] == "rest" and rest_names.count(name) > 1:
                # CloudWatch keys REST API metrics by name: whose errors these are cannot be told
                state[res["arn"]] = {"live": None, "failing": False, "observed": None, "shared_name": True}
                continue
            dimension, value = ("ApiName", name) if raw["kind"] == "rest" else ("ApiId", raw["id"])
            requests = self.daily("AWS/ApiGateway", "Count", "Sum", name)
            live = None if requests is None else sum(requests.values()) > 0
            errors = self.daily("AWS/ApiGateway", "5XXError", "Sum", name) or {}
            bad = sorted(d for d, e in errors.items() if e and requests.get(d) and e / requests[d] > ERROR_RATE)
            if bad:
                add("APIGW_5XX", res, f"{int(sum(errors.values()))} 5xx responses in {int(sum(requests.values()))} requests; "
                                      f"{len(bad)} day(s) above 10 %, first {bad[0][:10]}, last {self.ago(bad[-1])}",
                    self.stats_cmd("AWS/ApiGateway", "5XXError" if raw["kind"] == "rest" else "5xx", "Sum", dimension, value),
                    days={d[:10] for d in bad})
            observed, why = self.reach(lambda dims, d=dimension, v=value: (d, v) in dims, API_ALARM_METRICS)
            if live and observed is False:
                add("APIGW_NOT_OBSERVED", res, why, self.alarm_query(value))
            state[res["arn"]] = {"live": live, "failing": bool(bad), "now": bool(bad) and self.recent(bad[-1]),
                                 "observed": observed, "route": why if observed else ""}

        for res in self.by_type("event_rule"):
            raw, name = res["raw"], res["name"]
            if raw.get("State") != "ENABLED":
                state[res["arn"]] = {"live": False, "failing": False, "observed": None}
                continue
            invoked = self.metric("AWS/Events", "Invocations", "Sum", name)
            live = None if invoked is None else sum(invoked) > 0
            failed = self.daily("AWS/Events", "FailedInvocations", "Sum", name) or {}
            bad = sorted(day for day, v in failed.items() if v)
            if bad:
                add("EVENTS_FAILED", res, f"{int(sum(failed.values()))} event(s) not delivered on {len(bad)} day(s), "
                                          f"first {bad[0][:10]}, last {self.ago(bad[-1])}",
                    self.stats_cmd("AWS/Events", "FailedInvocations", "Sum", "RuleName", name), days={d[:10] for d in bad})
            observed, why = self.reach(lambda dims, n=name: ("RuleName", n) in dims, "FailedInvocations")
            if live and observed is False:
                add("EVENTS_NOT_OBSERVED", res, why, self.alarm_query(name))
            targets = self.s.items("events", "list_targets_by_rule", "Targets", Rule=name)
            bare = sorted(t["Id"] for t in targets if not t.get("DeadLetterConfig", {}).get("Arn"))
            if bare:
                add("EVENTS_TARGET_NO_DLQ", res, f"{plural(len(bare), 'target')} of {len(targets)} without one: {', '.join(bare[:5])}",
                    f"aws events list-targets-by-rule {self.cli} --rule {name} --query \"Targets[].[Id,Arn,DeadLetterConfig.Arn]\"")
            state[res["arn"]] = {"live": live, "failing": bool(bad), "now": bool(bad) and self.recent(bad[-1]),
                                 "observed": observed, "route": why if observed else ""}

        for res in self.by_type("connect_instance"):
            raw, name, instance = res["raw"], res["name"], res["raw"]["Id"]
            if raw.get("InstanceStatus") != "ACTIVE":
                state[res["arn"]] = {"live": False, "failing": False, "observed": None}
                continue
            used = [self.metric("AWS/Connect", m, "Maximum", instance) for m in ("CallsPerInterval", "ConcurrentActiveChats")]
            live = None if self.metrics is None else any(sum(u or []) > 0 for u in used)
            by_day, totals = {}, {}
            for metric in CONNECT_FAILURE_METRICS:
                label = f"AWS/Connect|{metric}|Sum|{instance}"
                for result in self.s.items("cloudwatch", "get_metric_data", "MetricDataResults"):
                    if result["Label"] == label:  # flow errors come as one series per flow: add them up
                        for day, value in zip(result.get("Timestamps", []), result.get("Values", [])):
                            if value:
                                by_day[day[:10]] = by_day.get(day[:10], 0) + value
                                totals[metric] = totals.get(metric, 0) + value
            if by_day:
                days = sorted(by_day)
                add("CONNECT_FAILURES", res, ", ".join(f"{int(n)} {m}" for m, n in sorted(totals.items()))
                    + f" on {len(days)} day(s), first {days[0]}, last {self.ago(days[-1])}",
                    self.stats_cmd("AWS/Connect", "CallsBreachingConcurrencyQuota", "Sum", "InstanceId", instance)
                    .replace(f"Value={instance}", f"Value={instance} Name=MetricGroup,Value=VoiceCalls"), days=set(days))
            observed, why = self.reach(lambda dims, i=instance: ("InstanceId", i) in dims, CONNECT_ALARM_METRICS)
            if live and observed is False:
                add("CONNECT_NOT_OBSERVED", res, why, self.alarm_query(instance))
            status, page = self.s.page("connect", "list_instance_attributes", InstanceId=instance)
            logs = {a.get("AttributeType"): a.get("Value") for a in page.get("Attributes", [])}.get("CONTACTFLOW_LOGS")
            if status == "ok" and logs != "true":
                add("CONNECT_FLOW_LOGS", res, f"CONTACTFLOW_LOGS is {logs or 'not set'}",
                    f"aws connect describe-instance-attribute {self.cli} --instance-id {instance} --attribute-type CONTACTFLOW_LOGS")
            state[res["arn"]] = {"live": live, "failing": bool(by_day), "now": bool(by_day) and self.recent(max(by_day)),
                                 "observed": observed, "route": why if observed else ""}

        for res in self.by_type("queue"):
            raw, name = res["raw"], res["name"]
            sent = self.metric("AWS/SQS", "NumberOfMessagesSent", "Sum", name)
            depth = int(raw.get("ApproximateNumberOfMessages", 0)) + int(raw.get("ApproximateNumberOfMessagesNotVisible", 0))
            traffic = None if sent is None else sum(sent) + depth
            attrs = f"aws sqs get-queue-attributes {self.cli} --queue-url {raw['QueueUrl']} --attribute-names"
            if res["arn"] not in is_dlq and idle(
                    res, traffic, f"0 messages sent in {self.s.data.get('window_days', 90)} days, empty, no producer or consumer, no stack",
                    self.stats_cmd("AWS/SQS", "NumberOfMessagesSent", "Sum", "QueueName", name)):
                continue
            sources = [e[0] for e in self.edges if e[1] == res["arn"] and e[2] in ("dead-letter", "destination OnFailure")]
            live = None if traffic is None else bool(traffic) or any(state.get(s, {}).get("live") for s in sources)
            failing, now, observed = False, False, None
            if res["arn"] in is_dlq:
                observed, why = self.reach(lambda dims, n=name: ("QueueName", n) in dims)
                if observed is False:
                    add("DLQ_NOT_OBSERVED", res, f"dead-letter queue of {', '.join(sorted(s.rsplit(':', 1)[-1] for s in sources))}; {why}",
                        self.alarm_query(name))
                if int(raw.get("ApproximateNumberOfMessages", 0)):
                    failing = now = True
                    add("DLQ_HAS_MESSAGES", res, f"{raw['ApproximateNumberOfMessages']} message(s) waiting", f"{attrs} ApproximateNumberOfMessages")
            else:
                if not raw.get("RedrivePolicy"):
                    add("SQS_DLQ", res, "no redrive policy", f"{attrs} RedrivePolicy")
                observed, why = self.reach(lambda dims, n=name: ("QueueName", n) in dims, BACKLOG_METRICS)
                if live and observed is False:
                    add("SQS_NOT_OBSERVED", res, why, self.alarm_query(name))
            ages = self.daily("AWS/SQS", "ApproximateAgeOfOldestMessage", "Maximum", name) or {}
            peak_day, oldest = max(ages.items(), key=lambda kv: (kv[1], kv[0]), default=("", 0))
            retention = int(raw.get("MessageRetentionPeriod", 345600))
            if oldest > retention / 2:
                behind = sorted(d for d, v in ages.items() if v > retention / 2)
                failing, now = True, now or self.recent(behind[-1])
                lost = "; messages reaching it are deleted unread" if oldest >= 0.99 * retention else ""
                add("SQS_MESSAGE_AGE", res, f"oldest message {oldest / 3600:.1f} h of {retention / 3600:.0f} h retention "
                                            f"on {peak_day[:10]}{lost}; behind on {len(behind)} day(s), last {self.ago(behind[-1])}",
                    self.stats_cmd("AWS/SQS", "ApproximateAgeOfOldestMessage", "Maximum", "QueueName", name),
                    days={d[:10] for d, v in ages.items() if v > retention / 2})
            state[res["arn"]] = {"live": live, "failing": failing, "now": now, "observed": observed,
                                 "route": why if observed else ""}

        services_by_cluster = {}
        for res in self.by_type("service"):
            raw, name = res["raw"], res["name"]
            services_by_cluster.setdefault(raw.get("clusterArn"), []).append(res)
            cluster = raw.get("clusterArn", "").rsplit("/", 1)[-1]
            describe = f"aws ecs describe-services {self.cli} --cluster {cluster} --services {name}"
            if not raw.get("desiredCount") and not raw.get("runningCount"):
                add("IDLE", res, "desired and running count 0", f"{describe} --query \"services[].[desiredCount,runningCount]\"")
                state[res["arn"]] = {"idle": True}
                continue
            live = raw.get("runningCount", 0) > 0
            failing = raw.get("runningCount", 0) < raw.get("desiredCount", 0) or any(
                d.get("rolloutState") == "FAILED" for d in raw.get("deployments", []))
            if failing:
                add("ECS_UNSTABLE", res, f"running {raw.get('runningCount')} of {raw.get('desiredCount')} desired",
                    f"{describe} --query \"services[].[desiredCount,runningCount,deployments[].rolloutState]\"")
            groups = {b["targetGroupArn"].split(":", 5)[-1] for b in raw.get("loadBalancers", []) if b.get("targetGroupArn")}
            observed, why = self.reach(lambda dims, n=name, c=cluster, g=groups: (
                ("ServiceName", n) in dims and all(v == c for k, v in dims if k == "ClusterName"))
                or any(k == "TargetGroup" and v in g for k, v in dims))
            if live and observed is False:
                add("ECS_NOT_OBSERVED", res, why, self.alarm_query(name))
            definition = self.task_definitions.get(raw.get("taskDefinition"))
            unlogged = sorted(c.get("name", "?") for c in (definition or {}).get("containerDefinitions", [])
                              if not c.get("logConfiguration"))
            if unlogged:
                add("ECS_NO_LOGS", res, f"{definition.get('family')}: no log driver for {', '.join(unlogged)}",
                    f"aws ecs describe-task-definition {self.cli} --task-definition {raw.get('taskDefinition')} "
                    '--query "taskDefinition.containerDefinitions[].[name,logConfiguration.logDriver]"')
            state[res["arn"]] = {"live": live, "failing": failing, "now": failing, "observed": observed,
                                 "route": why if observed else ""}

        for res in self.by_type("cluster"):
            services = services_by_cluster.get(res["arn"], [])
            if not any(not state.get(s["arn"], {}).get("idle") for s in services):
                # a rule or schedule may run tasks on it without any service
                if (not self.s.blind("ecs", "describe_services") and not self.touching(res["arn"])
                        and not self.stacks.get(res["arn"])):
                    add("IDLE", res, "no running service", f"aws ecs list-services {self.cli} --cluster {res['name']}")
                    state[res["arn"]] = {"idle": True}
                continue
            settings = {s["name"]: s["value"] for s in res["raw"].get("settings", [])}
            if settings.get("containerInsights") not in ("enabled", "enhanced"):
                add("ECS_INSIGHTS", res, f"containerInsights {settings.get('containerInsights', 'not set')}",
                    f"aws ecs describe-clusters {self.cli} --clusters {res['name']} --include SETTINGS --query \"clusters[].settings\"")
            state[res["arn"]] = {"live": any(state.get(s["arn"], {}).get("live") for s in services), "failing": False, "observed": None}

        functions = {r["name"] for r in self.resources.values() if r["type"] == "function"}  # AWS-managed ones too
        for res in self.by_type("log_group"):
            name = res["name"]
            owner_fn = name.removeprefix("/aws/lambda/") if name.startswith("/aws/lambda/") else None
            describe = f"aws logs describe-log-groups {self.cli} --log-group-name-prefix {name}"
            if owner_fn and owner_fn not in functions and not self.s.blind("lambda", "list_functions"):
                add("IDLE", res, f"function {owner_fn} no longer exists; {res['raw'].get('storedBytes', 0) / 1e6:.1f} MB stored",
                    f"aws lambda get-function {self.cli} --function-name {owner_fn}")
                state[res["arn"]] = {"idle": True}
                continue
            fn_state = state.get(self.arn_of("function", owner_fn), {}) if owner_fn else {}
            if fn_state.get("idle"):
                state[res["arn"]] = {"idle": True}
                continue
            if not res["raw"].get("retentionInDays"):
                monthly = res["raw"].get("storedBytes", 0) / 1e9 * LOG_PRICE_GB_MONTH
                add("LOG_RETENTION", res, f"no retention; {res['raw'].get('storedBytes', 0) / 1e6:.1f} MB stored"
                                          + (f", about ${monthly:,.2f} a month and growing" if monthly >= 0.01 else ""),
                    f"{describe} --query \"logGroups[].[logGroupName,retentionInDays,storedBytes]\"")
            state[res["arn"]] = fn_state or {"live": None, "failing": False, "observed": None}

        for res in self.by_type("load_balancer"):
            raw, name = res["raw"], res["name"]
            suffix = res["arn"].split(":loadbalancer/", 1)[-1]
            namespace, metric = {"application": ("AWS/ApplicationELB", "ProcessedBytes"),
                                 "network": ("AWS/NetworkELB", "ProcessedBytes")}.get(raw.get("Type"), (None, None))
            if not namespace:
                continue
            used = self.metric(namespace, metric, "Sum", suffix)
            traffic = None if used is None else sum(used)
            repro = self.stats_cmd(namespace, metric, "Sum", "LoadBalancer", suffix)
            if traffic == 0 and not self.stacks.get(res["arn"]):
                add("IDLE", res, f"0 bytes processed in {self.s.data.get('window_days', 90)} days; "
                                 f"about ${LB_PRICE_MONTH:,.2f} a month before traffic",
                    repro, monthly=LB_PRICE_MONTH)
                state[res["arn"]] = {"idle": True}
                continue
            groups = [g for g in self.s.items("elbv2", "describe_target_groups", "TargetGroups") if res["arn"] in g.get("LoadBalancerArns", [])]
            health = [h["TargetHealth"]["State"] for g in groups
                      for h in self.s.items("elbv2", "describe_target_health", "TargetHealthDescriptions", TargetGroupArn=g["TargetGroupArn"])]
            readable = not self.s.blind("elbv2", "describe_target_groups") and not self.s.blind("elbv2", "describe_target_health")
            failing = bool(readable and health and not any(s in ("healthy", "unavailable") for s in health))
            if failing:
                add("ELB_NO_HEALTHY_TARGET", res, f"{len(health)} target(s), none healthy ({', '.join(sorted(set(health)))})",
                    f"aws elbv2 describe-target-health {self.cli} --target-group-arn {groups[0]['TargetGroupArn']}")
            elif readable and not health:
                answered = (f"still receives requests ({traffic / 1e6:,.1f} MB answered with errors in "
                            f"{self.s.data.get('window_days', 90)} days): find what calls it before deleting; "
                            if traffic else "")
                add("ELB_NO_TARGETS", res, f"{plural(len(groups), 'target group')}, no target registered; {answered}"
                                           f"about ${LB_PRICE_MONTH:,.2f} a month",
                    f"aws elbv2 describe-target-groups {self.cli} --load-balancer-arn {res['arn']}", monthly=LB_PRICE_MONTH)
                state[res["arn"]] = {"idle": True}
                continue
            observed, why = self.reach(lambda dims, s=suffix: ("LoadBalancer", s) in dims, ELB_METRICS)
            if traffic and observed is False:
                add("ELB_NOT_OBSERVED", res, why, self.alarm_query(suffix))
            state[res["arn"]] = {"live": bool(traffic), "failing": failing, "now": failing, "observed": observed,
                                 "route": why if observed else ""}

        stopped_before = self.s.collected_at - timedelta(days=STOPPED_DAYS)
        volumes = {r["raw"]["VolumeId"]: r["raw"] for r in self.by_type("volume")}
        for res in self.by_type("instance"):
            raw = res["raw"]
            since = re.search(r"\((\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})", raw.get("StateTransitionReason", ""))
            when = to_dt(since.group(1).replace(" ", "T") + "+00:00") if since else None
            if raw.get("State", {}).get("Name") != "stopped" or not when or when > stopped_before:
                continue
            disks = [volumes.get(m.get("Ebs", {}).get("VolumeId"), {}) for m in raw.get("BlockDeviceMappings", [])]
            size = sum(d.get("Size", 0) for d in disks)
            monthly = sum(d.get("Size", 0) * EBS_PRICE_GB_MONTH.get(d.get("VolumeType"), 0.08) for d in disks)
            add("IDLE", res, f"stopped since {when:%Y-%m-%d}; its {size} GB of EBS volumes are still billed, "
                             f"about ${monthly:,.2f} a month", f"aws ec2 describe-instances {self.cli} --instance-ids {raw['InstanceId']} "
                             '--query "Reservations[].Instances[].[State.Name,StateTransitionReason]"', monthly=monthly,
                since=f"stopped {when:%Y-%m-%d}")
            state[res["arn"]] = {"idle": True}
        for res in self.by_type("volume"):
            raw = res["raw"]
            if raw.get("State") == "available":
                monthly = raw.get("Size", 0) * EBS_PRICE_GB_MONTH.get(raw.get("VolumeType"), 0.08)
                add("IDLE", res, f"not attached to any instance; {raw.get('Size')} GB {raw.get('VolumeType')}, about ${monthly:,.2f} a month",
                    f"aws ec2 describe-volumes {self.cli} --volume-ids {raw['VolumeId']} --query \"Volumes[].[State,Size,CreateTime]\"",
                    monthly=monthly)
                state[res["arn"]] = {"idle": True}
        for res in self.by_type("address"):
            raw = res["raw"]
            if not raw.get("AssociationId"):
                add("IDLE", res, f"not associated with anything; about ${EIP_PRICE_MONTH:,.2f} a month",
                    f"aws ec2 describe-addresses {self.cli} --allocation-ids {raw['AllocationId']}", monthly=EIP_PRICE_MONTH)
                state[res["arn"]] = {"idle": True}

        for res in self.by_type("nat_gateway"):
            gateway = res["raw"]["NatGatewayId"]
            sent = self.metric("AWS/NATGateway", "BytesOutToDestination", "Sum", gateway)
            if sent is not None and not sum(sent) and not self.stacks.get(res["arn"]):
                add("IDLE", res, f"0 bytes sent in {self.s.data.get('window_days', 90)} days; about ${NAT_PRICE_MONTH:,.2f} a month "
                                 "before data", self.stats_cmd("AWS/NATGateway", "BytesOutToDestination", "Sum", "NatGatewayId", gateway),
                    monthly=NAT_PRICE_MONTH)
                state[res["arn"]] = {"idle": True}
        for res in self.by_type("vpc_endpoint"):
            raw = res["raw"]
            used = self.metric("AWS/PrivateLinkEndpoints", "BytesProcessed", "Sum", raw["VpcEndpointId"])
            if used is not None and not sum(used) and not self.stacks.get(res["arn"]):
                zones = max(len(raw.get("SubnetIds", [])), 1)
                monthly = zones * ENDPOINT_PRICE_AZ_MONTH
                add("IDLE", res, f"{raw.get('ServiceName')}: 0 bytes in {self.s.data.get('window_days', 90)} days; "
                                 f"{plural(zones, 'Availability Zone')}, about ${monthly:,.2f} a month",
                    f"aws ec2 describe-vpc-endpoints {self.cli} --vpc-endpoint-ids {raw['VpcEndpointId']} "
                    '--query "VpcEndpoints[].[ServiceName,SubnetIds,CreationTimestamp]"', monthly=monthly)
                state[res["arn"]] = {"idle": True}

        for res in self.by_type("bucket"):
            name = res["name"]
            status, page = self.s.page("s3", "get_bucket_lifecycle_configuration", Bucket=name)
            if status == "absent":
                _, versioning = self.s.page("s3", "get_bucket_versioning", Bucket=name)
                versioned = versioning.get("Status") == "Enabled"
                add("S3_LIFECYCLE", res, "no lifecycle rule" + ("; versioned, so every old version is kept" if versioned else ""),
                    f"aws s3api get-bucket-lifecycle-configuration {self.cli} --bucket {name}")
            elif status == "ok":
                gaps = self.lifecycle_gaps(name, page)
                if gaps:
                    add("S3_LIFECYCLE_GAPS", res, "; ".join(gaps), f"aws s3api get-bucket-lifecycle-configuration {self.cli} --bucket {name}")
            state[res["arn"]] = {"live": None, "failing": False, "observed": None}

        self.capacity_rules(add, state)
        every_alarm = (self.alarms or []) + self.s.items("cloudwatch", "describe_alarms", "CompositeAlarms")
        for topic in sorted({a for alarm in every_alarm for a in alarm.get("AlarmActions", []) if ":sns:" in a}):
            if self.subscriptions.get(topic, None) is None:
                res = self.resources.get(topic) or {"arn": topic, "type": "topic", "name": topic.rsplit(":", 1)[-1]}
                users = sorted(a["AlarmName"] for a in every_alarm if topic in a.get("AlarmActions", []))
                delivered, failed = self.deliveries(topic.rsplit(":", 1)[-1])
                seen = ("" if delivered is None else
                        f"; it delivered {delivered:,.0f} notification(s) in the window, so someone was subscribed" if delivered else
                        f"; all {failed:,.0f} of its deliveries in the window failed" if failed else
                        "; it delivered nothing in the window")
                add("ALARM_TOPIC_UNVERIFIED", res, f"{len(users)} alarm(s) notify it: {', '.join(users[:5])}"
                    + (" …" if len(users) > 5 else "") + seen,
                    f"aws sns list-subscriptions-by-topic {self.cli} --topic-arn {topic}", status="UNVERIFIED")
        return findings, state

    def lifecycle_gaps(self, bucket, page):
        """What an existing lifecycle configuration still keeps forever. Any enabled rule counts, whatever its filter."""
        rules = [r for r in page.get("Rules", []) if r.get("Status") == "Enabled"]
        _, versioning = self.s.page("s3", "get_bucket_versioning", Bucket=bucket)
        gaps = []
        if versioning.get("Status") in ("Enabled", "Suspended") and not any(r.get("NoncurrentVersionExpiration") for r in rules):
            gaps.append(f"versioning {versioning['Status'].lower()} and no rule expires old versions")
        if not any(r.get("AbortIncompleteMultipartUpload") for r in rules):
            gaps.append("no rule aborts unfinished multipart uploads")
        return gaps

    def capacity_rules(self, add, state):
        """What is billed by the hour while barely used: stage caches, provisioned tables and shards, duplicate trails, and
        alarms on what is gone."""
        days = self.s.data.get("window_days", 90)
        names = {r["raw"]["id"]: r for r in self.by_type("api") if r["raw"]["kind"] == "rest"}
        for call in self.s.find("apigateway", "get_stages"):
            res = names.get(call["params"]["restApiId"])
            if not res or call["status"] != "ok" or state.get(res["arn"], {}).get("shared_name"):
                continue
            for stage in sorted(self.s.items("apigateway", "get_stages", "item", **call["params"]), key=lambda st: st["stageName"]):
                hits = self.metric("AWS/ApiGateway", "CacheHitCount", "Sum", f"{res['name']}/{stage['stageName']}")
                if not stage.get("cacheClusterEnabled") or hits is None or sum(hits):
                    continue
                size = str(stage.get("cacheClusterSize", "0.5"))
                monthly = API_CACHE_PRICE_HOUR.get(size, API_CACHE_PRICE_HOUR["0.5"]) * HOURS_A_MONTH
                add("APIGW_CACHE_UNUSED", res, f"stage {stage['stageName']}: {size} GB cache, 0 cache hits in {days} days; "
                                               f"about ${monthly:,.2f} a month", self.stats_cmd(
                                                   "AWS/ApiGateway", "CacheHitCount", "Sum", "ApiName", res["name"])
                    .replace(f"Value={res['name']}", f"Value={res['name']} Name=Stage,Value={stage['stageName']}"), monthly=monthly)

        for res in self.by_type("table"):
            raw = res["raw"]
            if raw.get("BillingModeSummary", {}).get("BillingMode", "PROVISIONED") != "PROVISIONED":
                continue
            # shortcut: the table only; provisioned global secondary indexes are billed too. Add them when one shows up.
            unused, monthly = [], 0.0
            for kind, metric, field in (("read", "ConsumedReadCapacityUnits", "ReadCapacityUnits"),
                                        ("write", "ConsumedWriteCapacityUnits", "WriteCapacityUnits")):
                provisioned = raw.get("ProvisionedThroughput", {}).get(field, 0)
                consumed = self.metric("AWS/DynamoDB", metric, "Sum", res["name"])
                if not provisioned or consumed is None:
                    continue
                share = max(consumed, default=0.0) / 86400 / provisioned
                if share < CAPACITY_UNUSED:
                    unused.append(f"{provisioned} {kind} units, busiest day averaged {share:.0%}")
                    monthly += provisioned * DDB_PRICE_HOUR[kind] * HOURS_A_MONTH * (1 - share)
            if unused and monthly >= MIN_MONTHLY:
                add("DDB_CAPACITY_UNUSED", res, f"{'; '.join(unused)} (a daily average: minute peaks can be higher); about "
                                               f"${monthly:,.2f} a month unused",
                    self.stats_cmd("AWS/DynamoDB", "ConsumedReadCapacityUnits", "Sum", "TableName", res["name"]), monthly=monthly)

        for res in self.by_type("stream"):
            raw = res["raw"]
            shards = raw.get("OpenShardCount", 0)
            written = self.metric("AWS/Kinesis", "IncomingBytes", "Sum", res["name"])
            if raw.get("StreamModeDetails", {}).get("StreamMode") == "ON_DEMAND" or not shards or written is None:
                continue
            share = max(written, default=0.0) / (shards * SHARD_BYTES_DAY)
            if not sum(written):
                detail, monthly = f"{plural(shards, 'shard')}, nothing written in {days} days", shards * SHARD_PRICE_MONTH
            elif shards > 1 and share < CAPACITY_UNUSED:
                needed = max(1, math.ceil(share * shards))
                detail = (f"{shards} shards, busiest day averaged {share:.0%} of their write capacity (a daily average: "
                          f"minute peaks and the 1,000 records/s limit can need more); {needed} would carry it")
                monthly = (shards - needed) * SHARD_PRICE_MONTH
            else:
                continue
            add("KINESIS_SHARDS_UNUSED", res, f"{detail}; about ${monthly:,.2f} a month",
                self.stats_cmd("AWS/Kinesis", "IncomingBytes", "Sum", "StreamName", res["name"]), monthly=monthly)

        self.duplicate_trails(add)
        self.orphaned_alarms(add)

    def duplicate_trails(self, add):
        """Logging trails whose management events another trail here already records: only the first copy is free. The
        organization trail, then multi-region trails, are taken as the copy to keep."""
        trails = []
        for trail in self.s.items("cloudtrail", "describe_trails", "trailList"):
            arn = trail["TrailARN"]
            status, selectors = self.s.page("cloudtrail", "get_event_selectors", TrailName=arn)
            logging_status, logging = self.s.page("cloudtrail", "get_trail_status", Name=arn)
            if status == "ok" and logging_status == "ok" and logging.get("IsLogging"):
                kinds = management_events(selectors)
                if kinds:
                    trails.append((not trail.get("IsOrganizationTrail"), not trail.get("IsMultiRegionTrail"), trail["Name"], trail, kinds))
        recorded = {}
        for *_, trail, kinds in sorted(trails, key=lambda t: t[:3]):
            again = sorted(kinds & set(recorded))
            if again:
                others = sorted({recorded[k] for k in again})
                add("CLOUDTRAIL_DUPLICATE", {"arn": trail["TrailARN"], "type": "trail", "name": trail["Name"]},
                    f"its {' and '.join(again)} management events are also recorded by {', '.join(others)}: this copy is "
                    "billed at $2.00 per 100,000 events", f"aws cloudtrail get-event-selectors --region "
                    f"{trail.get('HomeRegion', self.s.region)} --trail-name {trail['TrailARN']}")
            for kind in kinds:
                recorded.setdefault(kind, trail["Name"])

    def orphaned_alarms(self, add):
        """Alarms waiting for data from a resource the listing that would hold it does not: deleted, the alarm left behind."""
        existing = {}
        for (namespace, dimension), (service, operation) in ALARM_TARGETS.items():
            if self.s.find(service, operation) and not self.s.blind(service, operation):
                existing[namespace, dimension] = self.listed(service, operation)
        for alarm in self.alarms or []:
            stats = [alarm] if alarm.get("MetricName") else [q["MetricStat"] for q in alarm.get("Metrics", []) if q.get("MetricStat")]
            metrics = [st if "Namespace" in st else st.get("Metric", {}) for st in stats]
            if alarm.get("StateValue") != "INSUFFICIENT_DATA" or any(q.get("AccountId") for q in alarm.get("Metrics", [])):
                continue
            gone = sorted({(d["Name"], d["Value"]) for m in metrics for d in m.get("Dimensions", [])
                           if (m.get("Namespace"), d["Name"]) in existing and d["Value"] not in existing[m["Namespace"], d["Name"]]
                           and not re.match(r"^[a-z]{2}(-[a-z]+)+-\d\.", d["Value"])})  # a Lambda@Edge replica
            if not gone:
                continue
            period = min([alarm.get("Period") or 60] + [st.get("Period") or 60 for st in stats])
            monthly = ALARM_PRICE_MONTH["high" if period < 60 else "standard"] * max(len(metrics), 1)
            add("ALARM_ORPHANED", {"arn": alarm["AlarmArn"], "type": "alarm", "name": alarm["AlarmName"]},
                f"watches {', '.join(f'{k} {v}' for k, v in gone)}, which no longer exists; waiting for data since "
                f"{str(alarm.get('StateUpdatedTimestamp', ''))[:10]}; about ${monthly:,.2f} a month",
                f"aws cloudwatch describe-alarms {self.cli} --alarm-names {alarm['AlarmName']} "
                '--query "MetricAlarms[].[StateValue,StateUpdatedTimestamp,Dimensions]"', monthly=monthly,
                since=f"no data since {str(alarm.get('StateUpdatedTimestamp', ''))[:10]}")

    def listed(self, service, operation):
        """The names a listing holds, in the form alarm dimensions use."""
        pick = {("lambda", "list_functions"): ("Functions", lambda i: [i["FunctionName"]]),
                ("sqs", "list_queues"): ("QueueUrls", lambda u: [u.rsplit("/", 1)[-1]]),
                ("elbv2", "describe_load_balancers"): ("LoadBalancers", lambda b: [b["LoadBalancerArn"].split(":loadbalancer/", 1)[-1]]),
                ("stepfunctions", "list_state_machines"): ("stateMachines", lambda m: [m["stateMachineArn"]]),
                ("apigateway", "get_rest_apis"): ("items", lambda a: [a["name"]]),
                ("apigatewayv2", "get_apis"): ("Items", lambda a: [a["ApiId"]]),
                ("dynamodb", "list_tables"): ("TableNames", lambda t: [t]),
                ("sns", "list_topics"): ("Topics", lambda t: [t["TopicArn"].rsplit(":", 1)[-1]]),
                ("kinesis", "list_streams"): ("StreamNames", lambda n: [n]),
                ("ec2", "describe_nat_gateways"): ("NatGateways", lambda g: [] if g.get("State") in ("deleting", "deleted")
                                                   else [g["NatGatewayId"]])}
        key, names = pick[service, operation]
        found = {n for item in self.s.items(service, operation, key) for n in names(item)}
        if (service, operation) == ("kinesis", "list_streams"):
            found |= {s["StreamName"] for s in self.s.items(service, operation, "StreamSummaries")}
        return found

    def by_type(self, kind):
        return sorted((r for r in self.resources.values() if r["type"] == kind and not self.managed(r)), key=lambda r: r["name"])


def management_events(selectors):
    """{"read", "write"}: the management events a trail's basic or advanced event selectors record."""
    kinds = set()
    for selector in selectors.get("EventSelectors", []):
        if selector.get("IncludeManagementEvents", True):
            kinds |= {"All": {"read", "write"}, "ReadOnly": {"read"}, "WriteOnly": {"write"}}.get(selector.get("ReadWriteType", "All"), set())
    for selector in selectors.get("AdvancedEventSelectors", []):
        fields = {f.get("Field"): f for f in selector.get("FieldSelectors", [])}
        if "Management" in fields.get("eventCategory", {}).get("Equals", []):
            read_only = fields.get("readOnly", {}).get("Equals")
            kinds |= {"read"} if read_only == ["true"] else {"write"} if read_only == ["false"] else {"read", "write"}
    return kinds


def tier(finding, state):
    if finding["status"] == "UNVERIFIED":
        return 0
    if finding["rule"] in WASTE:
        return 5
    if finding["rule"] in CONFIGURATION:
        return 4
    s = state.get(finding["arn"], {})
    if s.get("live") and s.get("now") and s.get("observed") is False:
        return 1
    if s.get("live") and s.get("observed") is False:
        return 2
    if s.get("live") and s.get("failing"):
        return 3
    return 4


IAM_PREFIX = {"elbv2": "elasticloadbalancing", "resourcegroupstaggingapi": "tag", "apigatewayv2": "apigateway",
              "stepfunctions": "states"}


def iam_action(service, operation):
    """The IAM action behind a boto3 call: what to ask the account owner for when it is denied."""
    if service.startswith("apigateway"):
        return "apigateway:GET"  # API Gateway authorises reads by HTTP verb, not by operation
    return f"{IAM_PREFIX.get(service, service)}:{''.join(part.title() for part in operation.split('_'))}"


# The snapshot services that read a resource, by the service in its ARN, where the two names differ.
ARN_SERVICES = {"apigateway": {"apigateway", "apigatewayv2"}, "execute-api": {"apigateway", "apigatewayv2"},
                "states": {"stepfunctions"}, "elasticloadbalancing": {"elbv2"}}


def readers(resource):
    """The snapshot services whose denial hides a finding on this resource: its own, and CloudWatch for metrics."""
    parts = resource.split(":")
    service = parts[2] if len(parts) > 2 else ""
    return ARN_SERVICES.get(service, {service}) | {"cloudwatch"}


# Services a rule reasons from beyond the resource's own: when one is denied, the rule's silence proves nothing.
# Observability rules follow the alarm chain to its SNS subscribers; IDLE needs tags, stacks and every trigger source.
RULE_READERS = {rule: {"sns"} for rule in RULES if rule.endswith("_NOT_OBSERVED") or rule == "ALARM_TOPIC_UNVERIFIED"}
RULE_READERS["IDLE"] = {"resourcegroupstaggingapi", "cloudformation", "lambda", "events", "sns"}
RULE_READERS["ELB_NO_TARGETS"] = {"elbv2"}
RULE_READERS["ALARM_ORPHANED"] = {service for service, _ in ALARM_TARGETS.values()}


def coverage(snapshot):
    rows = {}
    for call in snapshot.calls:
        if call["status"] in ("denied", "error"):
            key = (call["service"], call["operation"])
            row = rows.setdefault(key, {"api": f"{key[0]}:{key[1]}", "status": call["status"], "code": call.get("code", ""),
                                        "count": 0, "consequence": CONSEQUENCES.get(key, "Not reviewed."),
                                        "action": iam_action(*key)})
            row["count"] += 1
    return [rows[k] for k in sorted(rows)]


STANDALONE = "Not connected to anything"
TIER_RANK = {1: 0, 2: 1, 3: 2, 4: 3, 5: 4, 0: 5}


def outside_label(ref):
    """A trigger that is not a reviewed resource: an EventBridge rule, a schedule, an API, a principal."""
    ref = str(ref)
    for prefix, kind in (("rule:", "rule"), ("schedule:", "schedule"), ("principal:", "service")):
        if ref.startswith(prefix):
            return f"{kind} {ref.removeprefix(prefix)}"
    if ref.startswith("arn:aws:events:") and ":rule/" in ref:  # the same rule as rule:NAME from its targets
        return "rule " + ref.rsplit("/", 1)[-1]
    if ref.startswith("arn:aws:execute-api:"):
        return "API " + ref.split(":")[5].split("/")[0]
    if ":dynamodb:" in ref and "/stream/" in ref:  # the stream label is a timestamp, with colons of its own
        return ref.split(":table/", 1)[-1].split("/", 1)[0] + " stream"
    return ref.rsplit(":", 1)[-1].rsplit("/", 1)[-1] or ref


def costs(review):
    """Spend by service (Cost Explorer, when collected), savings (Cost Optimization Hub) and log storage."""
    s = review.s
    logs = sorted(((r["raw"].get("storedBytes", 0), r["name"], bool(r["raw"].get("retentionInDays")))
                   for r in review.by_type("log_group")), key=lambda x: (-x[0], x[1]))
    never = sum(b for b, _, kept in logs if not kept) / 1e9
    log_storage = {"price": LOG_PRICE_GB_MONTH, "total_gb": round(sum(b for b, _, _ in logs) / 1e9, 3),
                   "never_gb": round(never, 3), "never_usd": round(never * LOG_PRICE_GB_MONTH, 2),
                   "top": [{"name": n, "gb": round(b / 1e9, 3), "usd": round(b / 1e9 * LOG_PRICE_GB_MONTH, 2), "expires": kept}
                           for b, n, kept in logs[:10] if round(b / 1e9, 3)]}
    status, page = s.page("ce", "get_cost_and_usage")
    periods = page.get("ResultsByTime", [])
    spend_filter = next((c["params"].get("Filter") for c in s.find("ce", "get_cost_and_usage")), None)
    by_service = {}
    for index, period in enumerate(periods):
        for group in period.get("Groups", []):
            row = by_service.setdefault(group["Keys"][0], [0.0] * len(periods))
            row[index] = round(float(group["Metrics"]["UnblendedCost"]["Amount"]), 2)
    spend = {"status": {"missing": "not collected"}.get(status, status),
             "months": [p["TimePeriod"]["Start"][:7] for p in periods],
             "estimated": any(p.get("Estimated") for p in periods),
             "unit": next((g["Metrics"]["UnblendedCost"]["Unit"] for p in periods for g in p.get("Groups", [])), "USD"),
             "rows": sorted(([k, v] for k, v in by_service.items() if any(v)), key=lambda kv: ([-x for x in kv[1][::-1]], kv[0])),
             "repro": f"aws ce get-cost-and-usage --region us-east-1 --time-period Start={periods[0]['TimePeriod']['Start']},"
                      f"End={periods[-1]['TimePeriod']['End']} --granularity MONTHLY --metrics UnblendedCost "
                      f"--group-by Type=DIMENSION,Key=SERVICE --filter '{json.dumps(spend_filter)}'" if periods else ""}
    status, page = s.page("cost-optimization-hub", "list_enrollment_statuses")
    enrolled = any(item.get("status") == "Active" for item in page.get("items", []))
    recommendations = sorted(({"id": r.get("recommendationId", ""), "resource": r.get("resourceArn") or r.get("resourceId", ""),
                               "type": r.get("currentResourceType", ""), "action": r.get("actionType", ""),
                               "savings": round(float(r.get("estimatedMonthlySavings") or 0), 2), "unit": r.get("currencyCode", "USD"),
                               "effort": r.get("implementationEffort", ""), "restart": bool(r.get("restartNeeded")),
                               "current": r.get("currentResourceSummary", ""), "recommended": r.get("recommendedResourceSummary", "")}
                              for r in s.items("cost-optimization-hub", "list_recommendations", "items")),
                             key=lambda r: (-r["savings"], r["resource"], r["id"]))
    hub = "not collected" if status == "missing" else status if status != "ok" else "ok" if enrolled else "not enrolled"
    if hub == "ok" and s.blind("cost-optimization-hub", "list_recommendations"):
        hub = "denied"
    return {"logs": log_storage, "spend": spend, "hub": {"status": hub, "recommendations": recommendations,
                                                          "savings": round(sum(r["savings"] for r in recommendations), 2)}}


def plain(text):
    """Prowler writes Markdown; the report shows text."""
    return re.sub(r"[*`]", "", str(text or "")).strip()


def security(prowler, snapshot, labels):
    """Failed Prowler checks for this account and region, minus those this review answers itself."""
    if prowler is None:
        return {"status": "not provided", "findings": [], "covered": 0}
    accounts = {f.get("cloud", {}).get("account", {}).get("uid") for f in prowler}
    if accounts - {snapshot.account}:
        raise ValueError(f"Prowler output is for account(s) {sorted(a for a in accounts if a)}, the snapshot for {snapshot.account}")
    rows, covered, versions, scanned = [], 0, set(), set()
    for f in prowler:
        resource = (f.get("resources") or [{}])[0]
        region = resource.get("region") or f.get("cloud", {}).get("region")
        versions.add(f.get("metadata", {}).get("product", {}).get("version", ""))
        scanned.add(str(f.get("time_dt", ""))[:10])
        if f.get("status_code") != "FAIL" or region != snapshot.region:
            continue
        check = f.get("metadata", {}).get("event_code", "")
        if check in PROWLER_COVERED:
            covered += 1
            continue
        rows.append({"severity": f.get("severity", "Unknown"), "check": check, "title": plain(f.get("finding_info", {}).get("title")),
                     "resource": resource.get("uid", ""), "name": resource.get("name", ""), "detail": plain(f.get("status_detail")),
                     "risk": plain(f.get("risk_details")), "fix": plain(f.get("remediation", {}).get("desc")),
                     "link": (f.get("remediation", {}).get("references") or [""])[0],
                     "workload": labels.get(resource.get("uid", ""), "")})
    rank = {s: i for i, s in enumerate(SEVERITIES)}
    rows.sort(key=lambda r: (rank.get(r["severity"], 9), r["check"], r["resource"]))
    return {"status": "ok", "findings": rows, "covered": covered, "version": ", ".join(sorted(versions - {""})),
            "scanned": max(scanned - {""}, default="")}


def linked(review, inside, open_by_arn):
    """Findings that explain each other: a queue falling behind while the function it feeds fails."""
    notes = []
    for src, dst, kind in sorted((str(s), str(d), k) for s, d, k in review.edges if s and d):
        if kind != "triggers" or src not in inside or dst not in inside:
            continue
        behind = [f for f in open_by_arn.get(src, []) if f["rule"] == "SQS_MESSAGE_AGE"]
        failing = [f for f in open_by_arn.get(dst, []) if f["rule"] in ("LAMBDA_ERRORS", "LAMBDA_THROTTLES")]
        for queue in behind:
            for fn in failing:
                both = sorted(set(queue["days"]) & set(fn["days"]))
                if both:
                    verb = "failed" if fn["rule"] == "LAMBDA_ERRORS" else "was throttled"
                    notes.append({"text": f"Check the consumer first. {queue['name']} feeds {fn['name']}, which {verb} on "
                                          f"{plural_days(len(both))} the queue fell behind (last {both[-1]}). Compare the "
                                          "function's errors with the queue's oldest-message age on those days to see whether "
                                          "the failures explain the delay.",
                                  "evidence": [[queue["rule"], queue["arn"]], [fn["rule"], fn["arn"]]]})
    return notes


def plural_days(n):
    return "the day" if n == 1 else f"{n} of the days"


def groups(review, labels, findings):
    """Resources that work together, from triggers, dead-letter links and stacks, with the findings on them."""
    open_by_arn = {}
    for f in findings:
        if not f.get("baselined"):
            open_by_arn.setdefault(f["arn"], []).append(f)
    members = {}
    for arn, res in review.resources.items():
        if not review.managed(res):
            members.setdefault(labels.get(arn) or STANDALONE, []).append(arn)
    out = []
    for name, arns in members.items():
        inside = set(arns)
        resources = []
        for arn in sorted(arns, key=lambda a: (review.resources[a]["type"], review.resources[a]["name"])):
            res = review.resources[arn]
            tiers = sorted({f["tier"] for f in open_by_arn.get(arn, [])}, key=TIER_RANK.get)
            resources.append({"arn": arn, "name": res["name"], "type": res["type"], "owner": review.owner(res)[0],
                              "tier": tiers[0] if tiers else None,
                              "rules": sorted({f["rule"] for f in open_by_arn.get(arn, [])}, key=RULE_ORDER.get),
                              "tiers": {f["rule"]: f["tier"] for f in open_by_arn.get(arn, [])}})
        edges = sorted({(str(src), str(dst), kind) for src, dst, kind in review.edges
                        if kind not in ("alarm action", "logs to") and src and dst and (src in inside or dst in inside)})
        outside = {ref: outside_label(ref) for edge in edges for ref in edge[:2] if ref not in inside}
        tiers = sorted({r["tier"] for r in resources if r["tier"] is not None}, key=TIER_RANK.get)
        by_tier = {}
        for arn in arns:
            for f in open_by_arn.get(arn, []):
                by_tier[f["tier"]] = by_tier.get(f["tier"], 0) + 1
        owners = sorted({r["owner"] for r in resources} - {"unknown"})
        ranked = sorted((f for arn in arns for f in open_by_arn.get(arn, [])),
                        key=lambda f: (TIER_RANK[f["tier"]], not f["last_seen"], RULE_ORDER[f["rule"]], f["name"]))  # failures lead
        first = {k: ranked[0][k] for k in ("rule", "title", "name", "arn", "detail", "repro", "tier", "last_seen")} if ranked else None
        out.append({"name": name, "worst": tiers[0] if tiers else None, "by_tier": dict(sorted(by_tier.items())),
                    "owners": owners, "resources": resources, "edges": [list(e) for e in edges],
                    "outside": dict(sorted(outside.items())), "first": first,
                    "stacks": sorted({review.stacks[a] for a in arns if a in review.stacks}),
                    "notes": [] if name == STANDALONE else linked(review, inside, open_by_arn)})
    return sorted(out, key=lambda g: (g["name"] == STANDALONE, TIER_RANK.get(g["worst"], 9),
                                      -sum(g["by_tier"].values()), g["name"]))


def squash(text):
    return re.sub(r"[^a-z0-9]", "", str(text).lower())


def resolve_scope(review, labels, spec):
    """tag:KEY=VALUE, workload:NAME or stack:NAME -> (description, member ARNs, TAG_MISSING findings).
    Members are what matches plus everything linked to it, because a team's DLQs, log groups and volumes are often
    untagged; those carry a TAG_MISSING finding."""
    kind, _, value = spec.partition(":")
    tagged = set()
    if kind == "tag":
        key, _, wanted = value.partition("=")
        if review.s.blind("resourcegroupstaggingapi", "get_resources"):
            raise ValueError("tags cannot be read with this caller (tag:GetResources denied): scope by workload or stack")
        tagged = {a for a, t in review.tags.items() if t.get(key) == wanted}
        seeds = tagged & set(review.resources)
    elif kind == "workload":
        seeds = {a for a in review.resources if labels.get(a) == value}
    elif kind == "stack":
        seeds = {a for a, stack in review.stacks.items() if stack == value and a in review.resources}
    else:
        raise ValueError(f"scope must be tag:KEY=VALUE, workload:NAME or stack:NAME, not {spec!r}")
    if not seeds:
        raise ValueError(f"nothing reviewed in this snapshot matches {spec}; run --find to see what does")
    members = reach_from(review, seeds)
    shared = []
    for lb in sorted(a for a in members if review.resources[a]["type"] == "load_balancer"):
        others = sorted({str(dst) for src, dst, kind in review.edges if src == lb and kind == "routes to" and dst not in members})
        if others:
            shared.append({"name": review.resources[lb]["name"], "arn": lb,
                           "others": [review.resources[o]["name"] if o in review.resources else outside_label(o)
                                      for o in others]})
    shared_arns = {s["arn"] for s in shared}
    missing = []
    if kind == "tag":
        for arn in sorted(members - tagged):
            res = review.resources[arn]
            if not review.managed(res) and arn not in shared_arns:  # shared: tagging it for one team is wrong
                missing.append({"rule": "TAG_MISSING", "arn": arn, "name": res["name"], "type": res["type"], "status": "FAIL",
                                "detail": f"linked to resources tagged {value}, but has no {key} tag", "tag": value,
                                "repro": f"aws resourcegroupstaggingapi get-resources {review.cli} --resource-arn-list {arn}",
                                "days": [], "monthly": 0.0})
    unreviewed = {}
    for arn in tagged - set(review.resources):
        parts = arn.split(":")
        kind_name = f"{parts[2]} {parts[5].split('/')[0]}" if len(parts) > 5 else arn
        unreviewed[kind_name] = unreviewed.get(kind_name, 0) + 1
    info = {"spec": spec, "kind": kind, "value": value, "resources": len(members), "matched": len(seeds),
            "linked": len(members - seeds), "unreviewed": sorted(unreviewed.items()), "shared": shared}
    return info, members, missing


def reach_from(review, seeds):
    """Everything linked to the seeds: triggers, dead-letter queues, log groups, volumes, stacks. A load balancer is
    reached from its target, but its other targets are not: one ALB in front of several products does not make them
    one product."""
    links = {}
    for src, dst, kind in review.edges:
        if kind == "alarm action" or src not in review.resources or dst not in review.resources:
            continue
        links.setdefault(dst, set()).add(src)
        if kind != "routes to":
            links.setdefault(src, set()).add(dst)
    by_stack = {}
    for arn, stack in review.stacks.items():
        if arn in review.resources:
            by_stack.setdefault(stack, set()).add(arn)
    members, todo = set(seeds), list(seeds)
    while todo:
        arn = todo.pop()
        for nxt in (links.get(arn, set()) | by_stack.get(review.stacks.get(arn), set())) - members:
            members.add(nxt)
            todo.append(nxt)
    return members


def find_scopes(review, labels, phrase):
    """What a phrase such as "booking site" could mean in this snapshot: tags, workloads, stacks, then loose names."""
    words = [squash(w) for w in phrase.split() if squash(w)]
    if not words:
        return []

    def hit(text):
        text = squash(text)
        return "".join(words) in text or all(w in text for w in words)

    out, covered = [], set()
    pairs = {}
    for arn, tags in review.tags.items():
        for key, value in tags.items():
            if not key.startswith("aws:") and hit(value):
                pairs.setdefault((key, value), set()).add(arn)
    for (key, value), arns in sorted(pairs.items(), key=lambda kv: (-len(kv[1]), kv[0])):
        reviewed = arns & set(review.resources)
        covered |= reviewed
        out.append((f"tag:{key}={value}", f"{len(arns)} tagged, {len(reviewed)} of them reviewed"))
    names = {}
    for arn, name in labels.items():
        if name and hit(name) and arn in review.resources:
            names.setdefault(name, set()).add(arn)
    for name, arns in sorted(names.items()):
        covered |= arns
        out.append((f"workload:{name}", plural(len(arns), "linked resource")))
    stacks = {}
    for arn, stack in review.stacks.items():
        if hit(stack) and arn in review.resources:
            stacks.setdefault(stack, set()).add(arn)
    for stack, arns in sorted(stacks.items()):
        covered |= arns
        out.append((f"stack:{stack}", plural(len(arns), "resource")))
    loose = sorted(r["name"] for a, r in review.resources.items() if a not in covered and hit(r["name"]))
    if loose:
        out.append(("", f"{len(loose)} more named like it, but not tagged, linked or in a stack: {', '.join(loose[:10])}"
                        + (" ..." if len(loose) > 10 else "")))
    return out


# Monitoring coverage: per live resource type, the columns a team would want, and which rule decides each cell.
MONITORING = {
    "function": (("Logs kept", "LOG_RETENTION", "logs"), ("Failure alarm", "LAMBDA_NOT_OBSERVED", "self"),
                 ("Failed async events kept", "LAMBDA_ASYNC_FAILURE", "async"), ("Tracing", "LAMBDA_TRACING", "self"),
                 ("Stream failures bounded", "STREAM_NO_FAILURE_HANDLING", "stream")),
    "queue": (("Backlog alarm", "SQS_NOT_OBSERVED", "self"), ("Dead-letter queue", "SQS_DLQ", "self"),
              ("Its DLQ alarmed", "DLQ_NOT_OBSERVED", "dlq")),
    "service": (("Logs kept", "ECS_NO_LOGS", "self"), ("Failure alarm", "ECS_NOT_OBSERVED", "self"),
                ("Container Insights", "ECS_INSIGHTS", "cluster")),
    "load_balancer": (("Error alarm", "ELB_NOT_OBSERVED", "self"),),
    "state_machine": (("Failure alarm", "SFN_NOT_OBSERVED", "self"),),
    "api": (("Error alarm", "APIGW_NOT_OBSERVED", "self"),),
    "event_rule": (("Failure alarm", "EVENTS_NOT_OBSERVED", "self"), ("Undelivered events kept", "EVENTS_TARGET_NO_DLQ", "self")),
    "connect_instance": (("Failure alarm", "CONNECT_NOT_OBSERVED", "self"), ("Flow logs", "CONNECT_FLOW_LOGS", "self")),
}
GRADES = ("at risk", "can be better", "can't tell", "good")


def grade(cells, failed):
    """A resource's hygiene in one word, from its monitoring cells; a failure with a missing alarm outranks any gap."""
    if failed and any(c[1] == "gap" and "alarm" in c[0].lower() for c in cells):
        return "at risk"
    if any(c[1] == "gap" for c in cells):
        return "can be better"
    return "can't tell" if any(c[1] == "unknown" for c in cells) else "good"


def route_state(state):
    """The alert route in words a column can hold, from what reach() found."""
    observed, route = state.get("observed"), state.get("route", "")
    if observed is None:
        return "unknown"
    if observed is False:
        return "none"
    if "acts on" in route:
        return "direct action"
    if "cannot be read, but the topic delivered" in route:
        return "delivered (subscribers unreadable)"
    if "the topic delivered" in route:
        return "delivered"
    if "no delivery from the topic" in route:
        return "subscribed, nothing delivered"
    return "subscribed"


def monitoring(review, state, findings):
    """One row per live resource: each column 'ok', 'gap' (with the finding's id), 'unknown' or 'n/a'."""
    by = {}
    for f in findings:
        by.setdefault((f["rule"], f["arn"]), f)
    dlq_of = {e[0]: e[1] for e in review.edges if e[2] == "dead-letter"}
    is_dlq = set(dlq_of.values())
    failed = {f["arn"] for f in findings if f["rule"] in FAILURE_RULES}
    rows = []
    for kind, columns in MONITORING.items():
        for res in review.by_type(kind):
            s = state.get(res["arn"], {})
            if s.get("idle") or s.get("live") is False or res["arn"] in is_dlq:
                continue
            targets = {"self": res["arn"], "logs": review.arn_of("log_group", f"/aws/lambda/{res['name']}"),
                       "dlq": dlq_of.get(res["arn"]), "cluster": res["raw"].get("clusterArn"),
                       "async": res["arn"] if kind == "function" and review.async_sources(res) else None,
                       "stream": res["arn"] if kind == "function" and review.streamed(res) else None}
            cells = []
            for title, rule, where in columns:
                target = targets[where]
                found = by.get((rule, target)) if target else None
                if found:
                    cells.append([title, "unknown" if found["status"] == "UNVERIFIED" else "gap", finding_id(found)])
                elif not target or target not in review.resources:
                    cells.append([title, "n/a", ""])
                elif rule.endswith("_NOT_OBSERVED") and s.get("observed") is None:
                    cells.append([title, "unknown", ""])
                else:
                    cells.append([title, "ok", ""])
            alarm = next((c for c in cells if "alarm" in c[0].lower() and c[0] != "Its DLQ alarmed"), None)
            route = route_state(s) if alarm else "n/a"
            rows.append({"arn": res["arn"], "name": res["name"], "type": kind, "live": s.get("live"),
                         "cells": cells, "route": route,
                         "grade": grade(cells, {res["arn"], targets["dlq"], targets["logs"]} & failed)})
    return sorted(rows, key=lambda r: (list(MONITORING).index(r["type"]), -sum(c[1] == "gap" for c in r["cells"]), r["name"]))


NOTE_FIELDS = ("workload", "happened", "uncertain", "check", "cites", "author")
READ_ONLY = re.compile(r"^aws [a-z0-9-]+ (describe|get|list|lookup|filter-log-events|batch-get|search)[a-z0-9-]*( |$)")


def finding_id(finding):
    return f"{finding['rule']} {finding['arn']}"


def evidence(report, top=3):
    """What an agent needs to explain the worst workloads: dated findings, links, owners, blind spots."""
    by_id = {finding_id(f): f for f in report["findings"] if not f.get("baselined")}
    out = []
    for group in [g for g in report["workloads"] if g["name"] != STANDALONE and g["first"]][:top]:
        arns = {r["arn"] for r in group["resources"]}
        findings = [{"id": i, "tier": f["tier"], "title": f["title"], "resource": f["name"], "detail": f["detail"],
                     "failure_days": f["days"], "last_seen": f["last_seen"], "owner": f["owner"],
                     "owner_source": f["owner_source"], "changed": f["changed"], "check": f["repro"],
                     "series": {k: {"days_nonzero": sum(1 for v in values if v), "total": round(sum(values), 3)}
                                for k, values in f.get("series", {}).items()}}
                    for i, f in by_id.items() if f["arn"] in arns]
        out.append({"workload": group["name"], "links": render.connections(group), "why_grouped": render.reason(group),
                    "resources": [{k: r[k] for k in ("name", "type", "owner")} for r in group["resources"]],
                    "findings": findings})
    return {"account": report["account"], "region": report["region"], "snapshot_day": report["collected_at"][:10],
            "window_days": report["window_days"], "recent_failure_days": RECENT_FAILURE_DAYS,
            "cannot_see": [f"{row['api']}: {row['consequence']}" for row in report["coverage"]],
            "workloads": out,
            "write": {"file": "notes.json", "shape": {"notes": [{k: "…" for k in NOTE_FIELDS}],
                                                      "decisions": [{**{k: "…" for k in DECISION_FIELDS},
                                                                     "branches": [{"if": "…", "then": "…"}], "verify": "…"}],
                                                      "question": {"text": "…", "author": "…"}},
                      "rules": ["decisions: your reply to the owner, at most three, the same ones you give in chat: "
                                "title (one line), observed (finding and date), matters, unknown, check (the smallest "
                                "read-only command that could change the recommendation), cites, author.",
                                "Optional per decision: branches, at most three {if: a result of the check, then: the "
                                "next step for that result}, 300 characters each; no branch authorizes a change, it "
                                "names what the owner decides next. verify: how the owner will know the action worked, "
                                "at most 400 characters.",
                                "question: the one question whose answer settles the most (often the 2 a.m. question "
                                "when nobody answered it), at most 400 characters.",
                                "One note per workload above, plain text, at most 900 characters per field.",
                                "happened: what the dated findings show, oldest to newest; say whether the failure is "
                                "ongoing (last seen within recent_failure_days of snapshot_day) or history.",
                                "uncertain: what the evidence cannot tell, including anything in cannot_see that applies.",
                                "check: one read-only aws CLI command (aws <service> describe-|get-|list-|lookup-|"
                                "filter-log-events…) that would settle the main uncertainty; no pipes, redirects or backticks.",
                                "cites: the ids of the findings the note relies on, from this file only.",
                                "author: the model that wrote it.",
                                "No root cause stated as fact: findings that coincide are a lead to test."]}}


DECISION_FIELDS = ("title", "observed", "matters", "unknown", "check", "cites", "author")
DECISION_OPTIONAL = ("branches", "verify")


def checked_command(check, what):
    if not READ_ONLY.match(check) or re.search(r"[;&|<>`$\r\n]", check):
        raise ValueError(f"{what}: check must be one read-only aws command, got {check!r}")


def load_brief(brief, findings):
    """The agent's reply as it goes into the report: at most three decisions and one question for the owner.
    Untrusted input to a page a client reads, so every citation must exist and every check must be read-only."""
    if not brief:
        return None
    known = {finding_id(f) for f in findings}
    decisions = brief.get("decisions", [])
    if len(decisions) > 3:
        raise ValueError(f"at most three decisions, got {len(decisions)}")
    clean = []
    for index, decision in enumerate(decisions, 1):
        what = f"decision {index}"
        if not set(DECISION_FIELDS) <= set(decision) <= set(DECISION_FIELDS + DECISION_OPTIONAL):
            raise ValueError(f"{what}: fields must be {DECISION_FIELDS}, optionally {DECISION_OPTIONAL}, got {sorted(decision)}")
        branches = decision.get("branches", [])
        if not isinstance(branches, list) or len(branches) > 3 or any(
                not isinstance(b, dict) or set(b) != {"if", "then"} or max(len(str(b["if"])), len(str(b["then"]))) > 300
                for b in branches):
            raise ValueError(f"{what}: branches must be at most three {{if, then}} of at most 300 characters each")
        if len(str(decision.get("verify", ""))) > 400:
            raise ValueError(f"{what}: verify over 400 characters")
        if not decision["cites"] or set(decision["cites"]) - known:
            raise ValueError(f"{what} cites unknown findings: {sorted(set(decision['cites']) - known)}")
        checked_command(decision["check"], what)
        if len(decision["title"]) > 160 or any(len(str(decision[k])) > 900 for k in ("observed", "matters", "unknown", "check")):
            raise ValueError(f"{what}: title over 160 or a field over 900 characters")
        clean.append({k: decision[k] for k in DECISION_FIELDS + DECISION_OPTIONAL if k in decision})
    question = brief.get("question") or {}
    if question and (set(question) != {"text", "author"} or len(question["text"]) > 400):
        raise ValueError("question must be {text, author} with text of at most 400 characters")
    return {"decisions": clean, "question": question or None}


def load_notes(notes, findings, workloads, edges=()):
    """Validate agent-written notes: they are untrusted input to a report a client will read."""
    known = {finding_id(f): f for f in findings}
    names = {g["name"] for g in workloads}
    members = {g["name"]: {r["arn"] for r in g["resources"]} for g in workloads}
    # A shared resource (a balancer in front of several services, a stream feeding another team's function) joins
    # no workload, but what it triggers or routes to ties it to each: its findings are evidence for them too.
    adjacent = {}
    for src, dst, kind in edges:
        if kind not in ("alarm action", "logs to") and src and dst:
            adjacent.setdefault(str(src), set()).add(str(dst))
            adjacent.setdefault(str(dst), set()).add(str(src))
    clean = []
    for note in notes:
        if set(note) != set(NOTE_FIELDS):
            raise ValueError(f"note fields must be {NOTE_FIELDS}, got {sorted(note)}")
        if note["workload"] not in names:
            raise ValueError(f"note for unknown workload {note['workload']!r}")
        if not note["cites"] or set(note["cites"]) - set(known):
            raise ValueError(f"note for {note['workload']} cites unknown findings: {sorted(set(note['cites']) - set(known))}")
        # A note explains one workload from its own evidence: a finding on one of its resources, or on a shared
        # resource linked to one. Findings elsewhere may support it, not carry it.
        own = members[note["workload"]]
        related = own | {a for arn in own for a in adjacent.get(arn, ())}
        if not any(known[c]["arn"] in related for c in note["cites"]):
            belong = sorted({known[c].get("workload") or "(no workload)" for c in note["cites"]})
            raise ValueError(f"note for {note['workload']} cites no finding in that workload or linked to it: "
                             f"{sorted(note['cites'])} belong to {belong}")
        checked_command(note["check"], f"note for {note['workload']}")
        if any(len(str(note[k])) > 900 for k in ("happened", "uncertain", "check")):
            raise ValueError(f"note for {note['workload']}: a field is longer than 900 characters")
        clean.append({k: note[k] for k in NOTE_FIELDS})
    return sorted(clean, key=lambda n: n["workload"])


def decision_of(entry):
    """A baseline entry as the report shows it. A reason without a known type is an accepted risk, as it always was."""
    kind, note = re.fullmatch(r"\s*(?:(fix by|accept until|delete by)\b)?[\s:]*(.*)", entry["reason"], re.DOTALL).groups()
    return {"type": kind or "accept until", "owner": entry["owner"], "until": entry["expires"], "note": " ".join(note.split())}


def build(data, entries=(), prowler=None, notes=(), scope=None, brief=None):
    snapshot = Snapshot(data)
    review = Review(snapshot)
    findings, state = review.evaluate()
    labels = review.workloads()
    scope_info, members = None, None
    if scope:
        scope_info, members, missing = resolve_scope(review, labels, scope)
        findings = [f for f in findings if f["arn"] in members] + missing
        review.resources = {arn: res for arn, res in review.resources.items() if arn in members}
    recent_after = snapshot.collected_at - timedelta(days=RECENT_DAYS)
    for finding in findings:
        res = review.resources.get(finding["arn"], {"name": finding["name"], "arn": finding["arn"]})
        finding["owner"], finding["owner_source"] = review.owner(res)
        finding["workload"] = labels.get(finding["arn"], "")
        changed = res.get("changed") or res.get("created")
        created = review.creators.get(finding["name"])
        when = max([d for d in (changed, to_dt(created[1]) if created else None) if d] or [None],
                   key=lambda d: d or datetime.min.replace(tzinfo=timezone.utc))
        finding["recent"] = bool(when and when >= recent_after)
        finding["changed"] = when.date().isoformat() if when else ""
        finding["tier"] = tier(finding, state)
        if finding["tier"] == 3:
            route = state.get(finding["arn"], {}).get("route") or (
                "alert route unknown: alarms or their subscribers cannot be read"
                if state.get(finding["arn"], {}).get("observed") is None else "")
            if route:
                finding["detail"] += f"; {route}"
        title, why, control, harness, fix = RULES[finding["rule"]]
        if finding["rule"] == "IDLE":
            title = IDLE_TITLES.get(finding["type"], title)
        practice = WELL_ARCHITECTED["rules"].get(finding["rule"])
        finding.update({"title": title, "why": why, "control": control, "harness": harness, "fix": fix,
                        "practice": practice and {"id": practice, **WELL_ARCHITECTED["practices"][practice]}})
        if finding["rule"] in WASTE or finding["monthly"]:
            created = res.get("created")
            finding["since"] = finding.get("since") or (f"created {created:%Y-%m-%d}" if created else "")
        finding["stack"] = review.stacks.get(finding["arn"], "")
        finding["last_seen"] = (finding["days"][-1] if finding["days"] else snapshot.today.isoformat()
                                if finding["rule"] in ("DLQ_HAS_MESSAGES", "ECS_UNSTABLE", "ELB_NO_HEALTHY_TARGET") else "")
        command = FIX_COMMANDS.get(finding["rule"])
        finding["fix_command"] = command(finding, review.cli) if command and finding["status"] == "FAIL" else ""
        finding["series"] = {f"{metric} ({stat.lower()})": review.series(namespace, metric, stat, finding["name"])
                             for namespace, metric, stat in SERIES.get(finding["type"], ())
                             if finding["tier"] in (1, 2, 3) and review.metrics is not None}
    findings.sort(key=lambda f: (f["tier"], RULE_ORDER[f["rule"]], f["arn"]))
    for finding in findings:
        finding["id"] = finding_id(finding)

    root = f"{snapshot.account}:{snapshot.region}"
    if entries and baseline is None:
        raise ValueError("--baseline needs the aws-iac-team-harness skill installed beside this one")
    entries = baseline.validate(list(entries)) if baseline else []
    # A decision about another account or region, or outside the scope, is neither matched nor retired here.
    loaded = entries
    entries = [e for e in entries if e["root"] == root and (members is None or e.get("resource") in members)]
    # A scoped page never carries other teams' decisions; an unscoped one carries all, so its export loses none.
    decisions = loaded if members is None else entries
    checked = [f for f in findings if f["status"] == "FAIL"]
    # One result per rule the review evaluated, PASS when nothing failed: the matcher takes a result as proof the
    # rule was checked here, so decisions on findings that are gone are retired. TAG_MISSING exists only in a
    # scoped review (what links to the scope but lacks its tag), so an unscoped run says nothing about it.
    evaluated = [rule for rule in RULES if rule != "TAG_MISSING" or scope]
    results = [Result(rule, root, "FAIL" if failed else "PASS", "", RULES[rule][4], failed)
               for rule in evaluated
               for failed in [[{"id": f["rule"], "resource": f["arn"], "fix": f["fix"], "_key": i}
                               for i, f in enumerate(checked) if f["rule"] == rule]]]
    applied, retired = (baseline.apply(results, entries, snapshot.today, scanners=set(RULES), per_rule=True)
                        if baseline else (results, []))
    # Matching nothing proves the finding is gone only where this caller could read everything the rule needs: the
    # resource's service, and the services the rule reasons from (alarm chains end at SNS, idleness needs triggers
    # and tags). A finding the review itself marked UNVERIFIED on that resource is not gone either.
    unreadable = {row["api"].split(":")[0] for row in coverage(snapshot)}
    unverified = {(f["rule"], f["arn"]) for f in findings if f["status"] == "UNVERIFIED"}

    def unprovable(key):
        rule, _, resource = key.split(" ", 2)
        return (rule, resource) in unverified or bool(unreadable & (readers(resource) | RULE_READERS.get(rule, set())))

    hidden = [r for r in retired if unprovable(r)]
    retired = [r for r in retired if r not in hidden]
    kept = {}
    for result in applied:
        for item in result.findings:
            kept[item["_key"]] = item["fix"]
    decided = {(e["id"], e["resource"]): decision_of(e) for e in entries}
    for index, finding in enumerate(checked):
        decision = decided.get((finding["rule"], finding["arn"]))
        if decision:
            finding["decision"] = decision
        # Only an accepted risk leaves the list: a promise to fix or delete is not a fix.
        finding["baselined"] = index not in kept and decision["type"] == "accept until"
        if index in kept and kept[index] != finding["fix"]:
            finding["expired"] = kept[index]
    owners = {}
    for res in review.resources.values():
        source = review.owner(res)[1]
        bucket = ("tag" if source.startswith("tag") else "stack" if "stack" in source else "AWS-created" if "AWS" in source
                  else "CloudTrail" if source.startswith("CloudTrail") else "unknown")
        owners[bucket] = owners.get(bucket, 0) + 1
    counts = {}
    for res in review.resources.values():
        counts[res["type"]] = counts.get(res["type"], 0) + 1
    workloads = groups(review, labels, findings)
    written = load_notes(notes, findings, workloads, review.edges)
    for group in workloads:
        group["analysis"] = [n for n in written if n["workload"] == group["name"]]
    secured = security(prowler, snapshot, labels)
    if members is not None:
        secured["findings"] = [f for f in secured["findings"] if f["resource"] in members]
    return {
        "brief": load_brief(brief, findings), "scope": scope_info, "monitoring": monitoring(review, state, findings),
        "workloads": workloads, "cost": costs(review), "security": secured,
        "account": snapshot.account, "region": snapshot.region, "collected_at": data["collected_at"],
        "caller": data.get("caller", ""), "window_days": data.get("window_days", 90), "tools": data.get("tools", {}),
        "runtimes_read": RUNTIMES["read"], "root": root, "resources": dict(sorted(counts.items())),
        "owners": dict(sorted(owners.items())), "coverage": coverage(snapshot), "findings": findings,
        # some are leftovers the account can delete (cf-templates-*, elasticbeanstalk-*): show their age
        "aws_managed": sorted(r["name"] + (f" (created {r['created']:%Y-%m-%d})" if r["created"] else "")
                              for r in review.resources.values() if review.managed(r)),
        "retired": retired, "unverified_decisions": hidden, "decisions": decisions, "rules": {k: {"title": v[0], "why": v[1], "control": v[2], "harness": v[3]} for k, v in RULES.items()},
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("snapshot", type=Path)
    source = parser.add_mutually_exclusive_group()
    source.add_argument("--baseline", type=Path, help="the decisions to apply; default: baseline.json beside --html, if there is one")
    source.add_argument("--no-baseline", action="store_true", help="apply no decisions, even if baseline.json is there")
    parser.add_argument("--html", type=Path, help="the report; with --by-tag, the index page, the teams' files beside it")
    parser.add_argument("--json", type=Path)
    parser.add_argument("--prowler", type=Path, help="Prowler output for the same account (prowler aws -M json-ocsf)")
    parser.add_argument("--evidence", type=Path, help="write the evidence an agent explains the worst workloads from")
    parser.add_argument("--notes", type=Path, help="notes.json the agent wrote from the evidence")
    parser.add_argument("--summary", type=Path, help="write the first page as short Markdown, for the agent to summarise from")
    parser.add_argument("--find", metavar="PHRASE", help='print what "booking site" or a team name matches, then stop')
    parser.add_argument("--scope", help="review only tag:KEY=VALUE, workload:NAME or stack:NAME and what links to it")
    parser.add_argument("--by-tag", metavar="KEY", help="one report and summary per value of this tag, and an index")
    args = parser.parse_args(argv)
    data = json.loads(args.snapshot.read_text(encoding="utf-8"))
    if args.find:
        review = Review(Snapshot(data))
        found = find_scopes(review, review.workloads(), args.find)
        for spec, what in found:
            print(f"--scope {spec}  ({what})" if spec else what)
        if not found:
            print(f"nothing matches {args.find!r}: try another word, or a tag, workload or stack name")
        return 0
    if not args.html:
        parser.error("--html is required unless --find is given")
    if args.by_tag:
        # by_tag writes one report and summary per team; the single-report outputs have no team to belong to.
        unsupported = [flag for flag, value in (("--scope", args.scope), ("--json", args.json), ("--evidence", args.evidence),
                                                ("--notes", args.notes), ("--summary", args.summary)) if value]
        if unsupported:
            parser.error(f"--by-tag writes one report and summary per team; it does not take {', '.join(unsupported)}")
    entries = []
    beside = args.html.with_name("baseline.json")
    if not args.baseline and not args.no_baseline and beside.exists():
        args.baseline = beside
    if args.baseline:
        # A missing file must not pass for a first review: the report would show every decided finding as open again.
        if not args.baseline.is_file():
            parser.error(f"--baseline {args.baseline}: no such file")
        try:
            loaded = json.loads(args.baseline.read_text(encoding="utf-8"))
        except ValueError as error:
            parser.error(f"--baseline {args.baseline}: not JSON ({error})")
        # {} or a notes file would pass for "no decisions" and show every decided finding as open again.
        if not isinstance(loaded, dict) or not isinstance(loaded.get("findings"), list):
            parser.error(f"--baseline {args.baseline}: not a baseline.json; it needs a \"findings\" list")
        entries = loaded["findings"]
        if entries and baseline is None:
            parser.error(f"--baseline needs the aws-iac-team-harness skill installed beside this one to apply {args.baseline}: "
                         "install it, or pass --no-baseline to review without the decisions")
        try:
            entries = baseline.validate(entries) if entries else []
        except ValueError as error:
            parser.error(f"--baseline {args.baseline}: {error}")
        print(f"{len(entries)} decision(s) loaded from {args.baseline.resolve()}")
    prowler = json.loads(args.prowler.read_text(encoding="utf-8")) if args.prowler else None
    written = json.loads(args.notes.read_text(encoding="utf-8")) if args.notes else {}
    notes = written.get("notes", [])
    brief = {k: written[k] for k in ("decisions", "question") if k in written}
    # the page must save to the file this review read, so the choice goes with the command
    where = (" --no-baseline" if args.no_baseline else
             f' --baseline "{args.baseline.resolve()}"' if args.baseline and args.baseline.resolve() != beside.resolve() else "")

    def serve(page):
        return f'To read it with the owner: python "{HERE / "serve.py"}" start "{page}"{where}'
    if args.by_tag:
        code = by_tag(data, args.by_tag, entries, prowler, args.html)
        if code == 0:
            print(serve("TEAM-REPORT.html"))
        return code
    report = build(data, entries, prowler, notes, args.scope, brief)
    if args.evidence:
        args.evidence.write_text(json.dumps(evidence(report), indent=1, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
    args.html.write_text(render.page(report), encoding="utf-8", newline="\n")
    if args.json:
        args.json.write_text(json.dumps(report, indent=1, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
    if args.summary:
        args.summary.write_text(render.summary(report, str(args.html)), encoding="utf-8", newline="\n")
    open_findings = [f for f in report["findings"] if not f.get("baselined")]
    by_tier = {}
    for finding in open_findings:
        by_tier[finding["tier"]] = by_tier.get(finding["tier"], 0) + 1
    expired = sum(1 for f in report["findings"] if f.get("expired"))
    print(f"{report['root']}: {len(open_findings)} open finding(s) by tier {dict(sorted(by_tier.items()))}, "
          f"{len(report['findings']) - len(open_findings)} accepted and {sum(map(render.planned, open_findings))} planned "
          f"from {len(entries)} decision(s) loaded "
          f"({expired} expired, {len(report['retired'])} finding(s) gone, {len(report['unverified_decisions'])} not checkable), "
          f"{len(report['coverage'])} API(s) not readable -> {args.html}")
    print(serve(args.html.resolve()))
    return 0


def by_tag(data, key, entries, prowler, index):
    """One collection, one report per team: every value of the tag gets its own scoped report and summary."""
    review = Review(Snapshot(data))
    values = sorted({t[key] for arn, t in review.tags.items() if t.get(key) and arn in review.resources})
    if not values:
        print(f"no reviewed resource carries the tag {key}")
        return 1
    rows = []
    for value in values:
        report = build(data, entries, prowler, (), f"tag:{key}={value}")
        stem = f"{index.stem}-{render.anchor(value)}"
        html = index.with_name(stem + ".html")
        html.write_text(render.page(report), encoding="utf-8", newline="\n")
        index.with_name(stem + ".md").write_text(render.summary(report, str(html)), encoding="utf-8", newline="\n")
        rows.append((value, html.name, report))
    index.write_text(render.index(key, rows, data), encoding="utf-8", newline="\n")
    print(f"{len(rows)} team report(s) by {key} -> {index}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
