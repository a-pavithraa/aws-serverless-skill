#!/usr/bin/env python3
"""Review a snapshot from collect.py: findings ranked by harm, owners, and a self-contained HTML report.

Usage:
    python review.py SNAPSHOT [--baseline baseline.json] [--prowler prowler.ocsf.json] --html report.html [--json findings.json]
                     [--evidence evidence.json] [--notes notes.json]

--evidence writes what the agent needs to explain the worst workloads; the agent writes notes.json from it (see
SKILL.md) and --notes renders those notes, labelled as the agent's, after checking every finding they cite exists
and that their command only reads.

Offline and deterministic: the same snapshot (and baseline) gives the same bytes. "Today" is the
snapshot's collection date, so baseline expiry and runtime deprecation are judged as of collection.

Tiers, by harm:
  1  live, failing in the last 7 days, and nobody is alerted
  2  live and nobody would be alerted (including failures older than 7 days: nobody would hear of the next one)
  3  live and failing in the window, alarmed (or the alarm chain cannot be checked)
  4  configuration findings on resources that are not idle
  5  idle: no traffic in the window, no trigger, no stack, not created by AWS
An idle resource gets only its IDLE finding: fixing the configuration of something to delete is waste.
Findings this caller cannot check are listed as UNVERIFIED, never as passes.
"""

import argparse
import json
import re
import sys
from collections import namedtuple
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent.parent / "aws-iac-team-harness" / "scripts"))
sys.path.insert(0, str(HERE))
import baseline  # noqa: E402  reused unchanged from aws-iac-team-harness
import render  # noqa: E402

RUNTIMES = json.loads((HERE.parent / "references" / "lambda-runtimes.json").read_text(encoding="utf-8"))
RECENT_DAYS = 30
ERROR_RATE = 0.10          # Trusted Advisor "high error rates": more than 10 % on a day
TIMEOUT_PRESSURE = 0.80    # maximum duration at 80 % of the timeout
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
    "DLQ_HAS_MESSAGES": ("Dead-letter queue holds messages", "Work has already failed and is waiting.", "", "",
                         "Inspect the messages, fix the cause, redrive or discard."),
    "SQS_MESSAGE_AGE": ("Messages close to expiry", "Oldest message older than half the retention period: messages will be lost.",
                        "", "", "Find why the consumer is behind or missing."),
    "ECS_NOT_OBSERVED": ("Running service: nobody is alerted", "Harness rule at runtime.", "", "HARNESS_AWS_5",
                         "Alarm on the service (CPU, memory, running task count, or its target group) with an action."),
    "ECS_UNSTABLE": ("Service below desired count", "Fewer tasks than desired, or a failed deployment.", "", "",
                     "Read the service events and stopped-task reasons."),
    "ECS_NO_LOGS": ("Container without a log driver", "Its output is lost: nothing to read when the task fails.", "ECS.9", "",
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
    "ELB_NO_TARGETS": ("Load balancer with nothing behind it", "No target registered: it answers every request with 503 and "
                       "is billed by the hour. Usually an environment that was scaled down or abandoned.", "", "",
                       "Confirm with the owner, then delete it, or register the targets it should serve."),
    "IDLE": ("Idle", "No traffic in the window, no trigger, no stack, not AWS-created.", "", "",
             "Confirm with the owner, then delete (export data first)."),
}
RULE_ORDER = {rule: index for index, rule in enumerate(RULES)}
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
}
# What each finding's sparkline shows: (namespace, metric, statistic) per resource type.
SERIES = {"function": (("AWS/Lambda", "Invocations", "Sum"), ("AWS/Lambda", "Errors", "Sum")),
          "queue": (("AWS/SQS", "NumberOfMessagesSent", "Sum"), ("AWS/SQS", "ApproximateAgeOfOldestMessage", "Maximum"))}
# Configuration findings never outrank failures and missing alarms, whatever state their resource is in.
CONFIGURATION = {"LAMBDA_RUNTIME", "LAMBDA_TRACING", "LOG_RETENTION", "SQS_DLQ", "ECS_INSIGHTS", "ECS_NO_LOGS", "S3_LIFECYCLE",
                 "LAMBDA_PC_UNUSED"}
CONSEQUENCES = {
    ("sns", "list_subscriptions_by_topic"): "Alarm chains end at the topic: whether anyone receives an alarm is UNVERIFIED.",
    ("sns", "list_topics"): "Alarm chains end at the topic: whether anyone receives an alarm is UNVERIFIED.",
    ("cloudformation", "describe_stacks"): "Stack membership only from aws:cloudformation:stack-name tags, which CloudFormation does not add to every type (not to SQS queues): an IDLE finding may be in a stack.",
    ("apigateway", "get_rest_apis"): "API Gateway edges only from Lambda resource policies; stage logging and throttling not reviewed.",
    ("apigatewayv2", "get_apis"): "API Gateway edges only from Lambda resource policies; stage logging and throttling not reviewed.",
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
    ("events", "list_rules"): "EventBridge triggers unknown: idle never claimed.",
    ("events", "list_targets_by_rule"): "EventBridge targets unknown: idle never claimed.",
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
                params = json.loads(event.get("CloudTrailEvent", "{}")).get("requestParameters") or {}
            except ValueError:
                params = {}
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
                self.add(f"{prefix}:elastic-ip/{address['AllocationId']}", "address", named(address, "AllocationId"), address)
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
        for call in self.s.find("events", "list_targets_by_rule"):
            rule = call["params"]["Rule"]
            for target in self.s.items("events", "list_targets_by_rule", "Targets", Rule=rule):
                self.edge(f"rule:{rule}", self.by_arn(target["Arn"]) or target["Arn"], "triggers")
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

        for src, dst, kind in self.edges:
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
            names = sorted(self.resources[a]["name"] for a in members
                           if self.resources[a]["type"] in ("function", "service", "queue"))
            name = (stack or project or names or sorted(self.resources[a]["name"] for a in members))[0]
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
        metric: only alarms watching it count. traffic: daily values, to catch alarms that never get data."""
        if self.alarms is None:
            return None, "alarms could not be read"
        alarms = [a for a in self.alarms if matching(a["dims"])]
        if not alarms:
            return False, "no alarm"
        if metric and not any(metric in a["watches"] for a in alarms):
            return False, f"no alarm on {metric}; alarms watch {', '.join(sorted({m for a in alarms for m in a['watches']}))} only"
        why, unknown = [], False
        for alarm in alarms:
            if metric and metric not in alarm["watches"]:
                continue
            silent = self.silent(alarm, traffic)
            if silent:
                why.append(silent)
                continue
            actions = alarm.get("AlarmActions", []) if alarm.get("ActionsEnabled", True) else []
            if not actions:
                why.append(f"alarm {alarm['AlarmName']} has no action")
                continue
            for action in actions:
                if ":sns:" not in action:
                    return True, f"alarm {alarm['AlarmName']} acts on {action.split(':')[2]}"
                subs = self.subscriptions.get(action)
                if subs is None:
                    unknown = True
                    continue
                confirmed = [s for s in subs if s.get("SubscriptionArn", "").startswith("arn:")]
                if confirmed:
                    return True, f"alarm {alarm['AlarmName']} → {action.rsplit(':', 1)[-1]} ({len(confirmed)} confirmed)"
                why.append(f"alarm {alarm['AlarmName']} notifies {action.rsplit(':', 1)[-1]}, which has no confirmed subscriber")
        if unknown:
            return None, "alarm topic subscribers cannot be read"
        return False, "; ".join(why)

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

        def add(rule, res, detail, repro, status="FAIL", days=(), monthly=0.0):
            findings.append({"rule": rule, "arn": res["arn"], "name": res["name"], "type": res["type"],
                             "status": status, "detail": detail, "repro": repro, "days": sorted(days),
                             "monthly": round(monthly, 2)})

        def idle(res, traffic, why, repro, monthly=0.0):
            if traffic is None or traffic or blind_triggers or self.touching(res["arn"]):
                return False
            if self.stacks.get(res["arn"]):
                return False
            add("IDLE", res, why + ("" if stacks_readable else " (stack membership from tags only: CloudFormation not readable)"), repro,
                monthly=monthly)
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
                add("LAMBDA_ERRORS", res, f"{int(sum(errors.values()))} errors in {int(sum(calls.values()))} invocations; "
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
            async_sources = [e for e in self.inbound(res["arn"])
                             if any(p in e[2] for p in ASYNC_PRINCIPALS) or str(e[0]).startswith(("rule:", "schedule:"))
                             or e[2] in ("subscription", "notifies")]
            has_failure_target = raw.get("DeadLetterConfig", {}).get("TargetArn") or any(
                e[0] == res["arn"] and e[2] == "destination OnFailure" for e in self.edges)
            if async_sources and not has_failure_target:
                add("LAMBDA_ASYNC_FAILURE", res, f"invoked asynchronously by {async_sources[0][0]}; failed events are dropped after retries",
                    f"{cfg} --query DeadLetterConfig && aws lambda list-function-event-invoke-configs {self.cli} --function-name {name}")
            if raw.get("TracingConfig", {}).get("Mode") != "Active":
                add("LAMBDA_TRACING", res, "tracing mode PassThrough", f"{cfg} --query TracingConfig")
            last = max([d for d in bad_days] + [d for d, v in throttled.items() if v], default="")
            state[res["arn"]] = {"live": live, "failing": failing, "now": self.recent(last), "observed": observed}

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
            elif not raw.get("RedrivePolicy"):
                add("SQS_DLQ", res, "no redrive policy", f"{attrs} RedrivePolicy")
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
            state[res["arn"]] = {"live": live, "failing": failing, "now": now, "observed": observed}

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
            observed, why = self.reach(lambda dims, n=name, c=cluster: ("ServiceName", n) in dims
                                       and all(v == c for k, v in dims if k == "ClusterName"))
            if live and observed is False:
                add("ECS_NOT_OBSERVED", res, why, self.alarm_query(name))
            definition = self.task_definitions.get(raw.get("taskDefinition"))
            unlogged = sorted(c.get("name", "?") for c in (definition or {}).get("containerDefinitions", [])
                              if not c.get("logConfiguration"))
            if unlogged:
                add("ECS_NO_LOGS", res, f"{definition.get('family')}: no log driver for {', '.join(unlogged)}",
                    f"aws ecs describe-task-definition {self.cli} --task-definition {raw.get('taskDefinition')} "
                    '--query "taskDefinition.containerDefinitions[].[name,logConfiguration.logDriver]"')
            state[res["arn"]] = {"live": live, "failing": failing, "now": failing, "observed": observed}

        for res in self.by_type("cluster"):
            services = services_by_cluster.get(res["arn"], [])
            if not any(not state.get(s["arn"], {}).get("idle") for s in services):
                if not self.s.blind("ecs", "describe_services"):
                    add("IDLE", res, "no running service", f"aws ecs list-services {self.cli} --cluster {res['name']}")
                    state[res["arn"]] = {"idle": True}
                continue
            settings = {s["name"]: s["value"] for s in res["raw"].get("settings", [])}
            if settings.get("containerInsights") not in ("enabled", "enhanced"):
                add("ECS_INSIGHTS", res, f"containerInsights {settings.get('containerInsights', 'not set')}",
                    f"aws ecs describe-clusters {self.cli} --clusters {res['name']} --include SETTINGS --query \"clusters[].settings\"")
            state[res["arn"]] = {"live": any(state.get(s["arn"], {}).get("live") for s in services), "failing": False, "observed": None}

        functions = {r["name"] for r in self.by_type("function")}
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
                answered = (f"{traffic / 1e6:,.1f} MB of requests answered with errors in {self.s.data.get('window_days', 90)} "
                            "days; " if traffic else "")
                add("ELB_NO_TARGETS", res, f"{plural(len(groups), 'target group')}, no target registered; {answered}"
                                           f"about ${LB_PRICE_MONTH:,.2f} a month",
                    f"aws elbv2 describe-target-groups {self.cli} --load-balancer-arn {res['arn']}", monthly=LB_PRICE_MONTH)
                state[res["arn"]] = {"idle": True}
                continue
            observed, _ = self.reach(lambda dims, s=suffix: ("LoadBalancer", s) in dims)
            state[res["arn"]] = {"live": bool(traffic), "failing": failing, "now": failing, "observed": observed}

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
                             '--query "Reservations[].Instances[].[State.Name,StateTransitionReason]"', monthly=monthly)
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

        for res in self.by_type("bucket"):
            name = res["name"]
            status, page = self.s.page("s3", "get_bucket_lifecycle_configuration", Bucket=name)
            if status == "absent":
                _, versioning = self.s.page("s3", "get_bucket_versioning", Bucket=name)
                versioned = versioning.get("Status") == "Enabled"
                add("S3_LIFECYCLE", res, "no lifecycle rule" + ("; versioned, so every old version is kept" if versioned else ""),
                    f"aws s3api get-bucket-lifecycle-configuration {self.cli} --bucket {name}")
            state[res["arn"]] = {"live": None, "failing": False, "observed": None}

        for topic in sorted({a for alarm in self.alarms or [] for a in alarm.get("AlarmActions", []) if ":sns:" in a}):
            if self.subscriptions.get(topic, None) is None:
                res = self.resources.get(topic) or {"arn": topic, "type": "topic", "name": topic.rsplit(":", 1)[-1]}
                users = sorted(a["AlarmName"] for a in self.alarms if topic in a.get("AlarmActions", []))
                add("ALARM_TOPIC_UNVERIFIED", res, f"{len(users)} alarm(s) notify it: {', '.join(users[:5])}"
                    + (" …" if len(users) > 5 else ""), f"aws sns list-subscriptions-by-topic {self.cli} --topic-arn {topic}",
                    status="UNVERIFIED")
        return findings, state

    def by_type(self, kind):
        return sorted((r for r in self.resources.values() if r["type"] == kind and not self.managed(r)), key=lambda r: r["name"])


def tier(finding, state):
    if finding["status"] == "UNVERIFIED":
        return 0
    if finding["rule"] in ("IDLE", "ELB_NO_TARGETS"):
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


def coverage(snapshot):
    rows = {}
    for call in snapshot.calls:
        if call["status"] in ("denied", "error"):
            key = (call["service"], call["operation"])
            row = rows.setdefault(key, {"api": f"{key[0]}:{key[1]}", "status": call["status"], "code": call.get("code", ""),
                                        "count": 0, "consequence": CONSEQUENCES.get(key, "Not reviewed.")})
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
    if ref.startswith("arn:aws:execute-api:"):
        return "API " + ref.split(":")[5].split("/")[0]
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
                              "rules": sorted({f["rule"] for f in open_by_arn.get(arn, [])}, key=RULE_ORDER.get)})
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
            "write": {"file": "notes.json", "shape": {"notes": [{k: "…" for k in NOTE_FIELDS}]},
                      "rules": ["One note per workload above, plain text, at most 900 characters per field.",
                                "happened: what the dated findings show, oldest to newest; say whether the failure is "
                                "ongoing (last seen within recent_failure_days of snapshot_day) or history.",
                                "uncertain: what the evidence cannot tell, including anything in cannot_see that applies.",
                                "check: one read-only aws CLI command (aws <service> describe-|get-|list-|lookup-|"
                                "filter-log-events…) that would settle the main uncertainty; no pipes, redirects or backticks.",
                                "cites: the ids of the findings the note relies on, from this file only.",
                                "author: the model that wrote it.",
                                "No root cause stated as fact: findings that coincide are a lead to test."]}}


def load_notes(notes, findings, workloads):
    """Validate agent-written notes: they are untrusted input to a report a client will read."""
    known = {finding_id(f) for f in findings}
    names = {g["name"] for g in workloads}
    clean = []
    for note in notes:
        if set(note) != set(NOTE_FIELDS):
            raise ValueError(f"note fields must be {NOTE_FIELDS}, got {sorted(note)}")
        if note["workload"] not in names:
            raise ValueError(f"note for unknown workload {note['workload']!r}")
        if not note["cites"] or set(note["cites"]) - known:
            raise ValueError(f"note for {note['workload']} cites unknown findings: {sorted(set(note['cites']) - known)}")
        if not READ_ONLY.match(note["check"]) or re.search(r"[;&|<>`$]", note["check"]):
            raise ValueError(f"note for {note['workload']}: check must be one read-only aws command, got {note['check']!r}")
        if any(len(str(note[k])) > 900 for k in ("happened", "uncertain", "check")):
            raise ValueError(f"note for {note['workload']}: a field is longer than 900 characters")
        clean.append({k: note[k] for k in NOTE_FIELDS})
    return sorted(clean, key=lambda n: n["workload"])


def build(data, entries=(), prowler=None, notes=()):
    snapshot = Snapshot(data)
    review = Review(snapshot)
    findings, state = review.evaluate()
    labels = review.workloads()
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
        title, why, control, harness, fix = RULES[finding["rule"]]
        finding.update({"title": title, "why": why, "control": control, "harness": harness, "fix": fix})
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
    entries = baseline.validate(list(entries))
    checked = [f for f in findings if f["status"] == "FAIL"]
    results = [Result(rule, root, "FAIL", "", RULES[rule][4],
                      [{"id": f["rule"], "resource": f["arn"], "fix": f["fix"], "_key": i}
                       for i, f in enumerate(checked) if f["rule"] == rule])
               for rule in sorted({f["rule"] for f in checked})]
    applied, retired = baseline.apply(results, entries, snapshot.today)
    kept = {}
    for result in applied:
        for item in result.findings:
            kept[item["_key"]] = item["fix"]
    for index, finding in enumerate(checked):
        finding["baselined"] = index not in kept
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
    written = load_notes(notes, findings, workloads)
    for group in workloads:
        group["analysis"] = [n for n in written if n["workload"] == group["name"]]
    return {
        "workloads": workloads, "cost": costs(review), "security": security(prowler, snapshot, labels),
        "account": snapshot.account, "region": snapshot.region, "collected_at": data["collected_at"],
        "caller": data.get("caller", ""), "window_days": data.get("window_days", 90), "tools": data.get("tools", {}),
        "runtimes_read": RUNTIMES["read"], "root": root, "resources": dict(sorted(counts.items())),
        "owners": dict(sorted(owners.items())), "coverage": coverage(snapshot), "findings": findings,
        # some are leftovers the account can delete (cf-templates-*, elasticbeanstalk-*): show their age
        "aws_managed": sorted(r["name"] + (f" (created {r['created']:%Y-%m-%d})" if r["created"] else "")
                              for r in review.resources.values() if review.managed(r)),
        "retired": retired, "rules": {k: {"title": v[0], "why": v[1], "control": v[2], "harness": v[3]} for k, v in RULES.items()},
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("snapshot", type=Path)
    parser.add_argument("--baseline", type=Path, help="baseline.json in the aws-iac-team-harness format")
    parser.add_argument("--html", type=Path, required=True)
    parser.add_argument("--json", type=Path)
    parser.add_argument("--prowler", type=Path, help="Prowler output for the same account (prowler aws -M json-ocsf)")
    parser.add_argument("--evidence", type=Path, help="write the evidence an agent explains the worst workloads from")
    parser.add_argument("--notes", type=Path, help="notes.json the agent wrote from the evidence")
    parser.add_argument("--summary", type=Path, help="write the first page as short Markdown, for the agent to summarise from")
    args = parser.parse_args(argv)
    data = json.loads(args.snapshot.read_text(encoding="utf-8"))
    entries = []
    if args.baseline and args.baseline.is_file():
        entries = json.loads(args.baseline.read_text(encoding="utf-8")).get("findings", [])
    prowler = json.loads(args.prowler.read_text(encoding="utf-8")) if args.prowler else None
    notes = json.loads(args.notes.read_text(encoding="utf-8")).get("notes", []) if args.notes else []
    report = build(data, entries, prowler, notes)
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
    print(f"{report['root']}: {len(open_findings)} open finding(s) by tier {dict(sorted(by_tier.items()))}, "
          f"{len(report['findings']) - len(open_findings)} baselined, {len(report['coverage'])} API(s) not readable -> {args.html}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
