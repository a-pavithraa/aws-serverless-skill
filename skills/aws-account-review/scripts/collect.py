#!/usr/bin/env python3
"""Collect a raw, read-only snapshot of one AWS account and region for review.py.

Usage:
    python collect.py --list-regions [--profile NAME]      which regions hold anything to review
    python collect.py --region us-east-1 [--region eu-west-1] [--profile NAME] [--role-arn ARN] [--cost] --out DIR

Every call is recorded with its parameters and status: ok, absent (the resource has no such
configuration, e.g. no lifecycle rule) or denied (the caller may not make it). A denied call is
a result, never a crash; review.py reports what it hides as UNVERIFIED. Nothing is written to AWS.
One file per region: DIR/snapshot-<account>-<region>-<YYYYMMDDTHHMMZ>.json. It holds resource
names and account IDs: keep it out of version control.

--cost also reads this region's spend by service from Cost Explorer, which AWS bills at $0.01 per
request (one request per region). Cost Optimization Hub recommendations are free and always read.
"""

import argparse
import json
import sys
import threading
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path

import boto3
import botocore
import botocore.credentials
import botocore.session
from botocore.config import Config
from botocore.exceptions import ClientError

SCHEMA = 1
WINDOW_DAYS = 90
DENIED = {"AccessDenied", "AccessDeniedException", "AuthorizationError", "UnauthorizedOperation",
          "UnauthorizedException", "Forbidden"}
ABSENT = {"ResourceNotFoundException", "NoSuchLifecycleConfiguration", "NoSuchTagSet",
          "NoSuchBucket", "AWS.SimpleQueueService.NonExistentQueue", "NotFound", "NoSuchEntity",
          "InvalidAccessException"}
CREATE_EVENTS = ("CreateFunction20150331", "CreateQueue", "CreateBucket", "CreateCluster", "CreateService",
                 "CreateLogGroup", "CreateTopic", "RunInstances", "CreateLoadBalancer", "CreateVolume", "AllocateAddress",
                 "CreateStateMachine", "CreateRestApi", "CreateApi")
# Called to learn what the caller cannot see (review.py names the consequence of each denial);
# stacks, when readable, also give exact stack membership.
PROBE_ONLY = (("cloudformation", "describe_stacks", {}), ("apigateway", "get_rest_apis", {}),
              ("apigatewayv2", "get_apis", {}), ("dynamodb", "list_tables", {}),
              ("cloudtrail", "describe_trails", {}), ("config", "describe_configuration_recorder_status", {}),
              ("securityhub", "get_enabled_standards", {}))
LAMBDA_METRICS = (("Invocations", "Sum"), ("Errors", "Sum"), ("Throttles", "Sum"), ("Duration", "Maximum"))
SQS_METRICS = (("NumberOfMessagesSent", "Sum"), ("ApproximateAgeOfOldestMessage", "Maximum"))
# ProcessedBytes, not RequestCount: RequestCount skips requests rejected before a target is chosen (no healthy target)
LB_METRICS = {"application": ("AWS/ApplicationELB", "ProcessedBytes"), "network": ("AWS/NetworkELB", "ProcessedBytes")}
EVENTS_METRICS = (("Invocations", "Sum"), ("FailedInvocations", "Sum"))
STATES_METRICS = (("ExecutionsStarted", "Sum"), ("ExecutionsFailed", "Sum"), ("ExecutionsTimedOut", "Sum"))
# (label, CloudWatch name): HTTP APIs call it 5xx, REST APIs 5XXError; one label lets one rule read both
API_METRICS = {"rest": ("ApiName", (("Count", "Count"), ("5XXError", "5XXError"))),
               "http": ("ApiId", (("Count", "Count"), ("5XXError", "5xx")))}
STREAM_SOURCES = (":kinesis:", ":dynamodb:")
# calls rejected or dropped, and whether any calls or chats ran at all (VoiceCalls and Chats metric groups)
CONNECT_METRICS = (("VoiceCalls", "CallsPerInterval", "Maximum"), ("VoiceCalls", "ThrottledCalls", "Sum"),
                   ("VoiceCalls", "CallsBreachingConcurrencyQuota", "Sum"), ("Chats", "ConcurrentActiveChats", "Maximum"))
GLOBAL = {"ce": "us-east-1", "cost-optimization-hub": "us-east-1"}  # these APIs answer only in us-east-1


def bucket_region(constraint):
    """GetBucketLocation answers None for us-east-1 and the legacy EU for eu-west-1."""
    return {None: "us-east-1", "": "us-east-1", "EU": "eu-west-1"}.get(constraint, constraint)


def assumed(session, role_arn):
    """A session on the role whose credentials renew themselves: a large account or several regions outlast the hour
    assume_role grants, and expired credentials would turn every later call into an error."""
    sts = session.client("sts")

    def renew():
        creds = sts.assume_role(RoleArn=role_arn, RoleSessionName="account-review")["Credentials"]
        return {"access_key": creds["AccessKeyId"], "secret_key": creds["SecretAccessKey"],
                "token": creds["SessionToken"], "expiry_time": creds["Expiration"].isoformat()}

    core = botocore.session.get_session()
    # botocore has no public setter; this is how its own assume-role provider attaches refreshable credentials
    core._credentials = botocore.credentials.RefreshableCredentials.create_from_metadata(renew(), renew, "assume-role")
    return boto3.Session(botocore_session=core)


def clean(response):
    return {k: v for k, v in (response or {}).items() if k != "ResponseMetadata"}


def slim_task_definition(page):
    """Container names and log drivers only: environment variables and commands may hold secrets."""
    definition = page.get("taskDefinition", {})
    return {"taskDefinition": {
        "taskDefinitionArn": definition.get("taskDefinitionArn"), "family": definition.get("family"),
        "containerDefinitions": [{"name": c.get("name"), **({"logConfiguration": {"logDriver": c["logConfiguration"].get("logDriver")}}
                                                          if c.get("logConfiguration") else {})}
                                 for c in definition.get("containerDefinitions", [])]}}


def slim_instances(page):
    """What the review uses: state, since when, disks, tags. Not user data, IPs or network details."""
    keep = ("InstanceId", "InstanceType", "State", "StateTransitionReason", "LaunchTime", "Tags", "BlockDeviceMappings")
    return {"Reservations": [{"Instances": [{k: i[k] for k in keep if k in i} for r in page.get("Reservations", [])
                                            for i in r.get("Instances", [])]}],
            **({"NextToken": page["NextToken"]} if page.get("NextToken") else {})}


SLIM = {("ecs", "describe_task_definition"): slim_task_definition, ("ec2", "describe_instances"): slim_instances}


class Collector:
    def __init__(self, session, region, now, cost=False):
        self.region = region
        self.cost = cost
        self.now = now
        self.session = session
        self.config = Config(retries={"max_attempts": 10, "mode": "adaptive"})
        self.clients = {}
        self.calls = []
        self.lock = threading.Lock()  # each() calls from 8 threads; a boto3 session is not thread-safe

    def client(self, service):
        with self.lock:
            if service not in self.clients:
                self.clients[service] = self.session.client(service, region_name=GLOBAL.get(service, self.region),
                                                            config=self.config)
            return self.clients[service]

    def call(self, service, operation, **params):
        record = {"service": service, "operation": operation, "params": params, "status": "ok", "pages": []}
        client = self.client(service)
        try:
            if client.can_paginate(operation):
                record["pages"] = [clean(page) for page in client.get_paginator(operation).paginate(**params)]
            else:
                record["pages"] = [clean(getattr(client, operation)(**params))]
            slim = SLIM.get((service, operation))
            if slim:
                record["pages"] = [slim(page) for page in record["pages"]]
        except ClientError as error:
            code = error.response.get("Error", {}).get("Code", "")
            record["status"] = "denied" if code in DENIED else "absent" if code in ABSENT else "error"
            record["code"] = code
            record["message"] = str(error)[:300]
        except botocore.exceptions.BotoCoreError as error:
            record["status"], record["code"], record["message"] = "error", type(error).__name__, str(error)[:300]
        with self.lock:
            self.calls.append(record)
        return record

    @staticmethod
    def items(record, key):
        return [item for page in record["pages"] for item in page.get(key, [])]

    def each(self, fn, items):
        with ThreadPoolExecutor(max_workers=8) as pool:
            return list(pool.map(fn, items))

    def run(self):
        identity = self.call("sts", "get_caller_identity")
        if identity["status"] != "ok":  # wrong or expired credentials: every other call would fail the same way
            return identity, []
        for service, operation, params in PROBE_ONLY:
            record = self.call(service, operation, **params)
            if operation == "describe_stacks":
                stacks = sorted(s["StackName"] for s in self.items(record, "Stacks"))
                self.each(lambda s: self.call("cloudformation", "list_stack_resources", StackName=s), stacks)
        self.call("resourcegroupstaggingapi", "get_resources")

        functions = self.items(self.call("lambda", "list_functions"), "Functions")
        names = sorted(f["FunctionName"] for f in functions)
        mappings = self.items(self.call("lambda", "list_event_source_mappings"), "EventSourceMappings")
        streamed = sorted({m["FunctionArn"].split(":")[6] for m in mappings
                           if any(s in m.get("EventSourceArn", "") for s in STREAM_SOURCES)})
        self.each(lambda n: self.call("lambda", "get_policy", FunctionName=n), names)
        self.each(lambda n: self.call("lambda", "list_function_event_invoke_configs", FunctionName=n), names)
        provisioned = self.each(lambda n: self.call("lambda", "list_provisioned_concurrency_configs", FunctionName=n), names)
        aliases = sorted((r["params"]["FunctionName"], c["FunctionArn"].rsplit(":", 1)[-1])
                         for r in provisioned for c in self.items(r, "ProvisionedConcurrencyConfigs"))

        urls = sorted(self.items(self.call("sqs", "list_queues"), "QueueUrls"))
        queues = self.each(lambda u: self.call("sqs", "get_queue_attributes", QueueUrl=u, AttributeNames=["All"]), urls)
        queue_names = sorted(u.rsplit("/", 1)[-1] for u in urls)

        topics = sorted(t["TopicArn"] for t in self.items(self.call("sns", "list_topics"), "Topics"))
        self.each(lambda t: self.call("sns", "list_subscriptions_by_topic", TopicArn=t), topics)

        # without AlarmTypes only metric alarms come back, and composite alarms are often the ones with actions
        self.call("cloudwatch", "describe_alarms", AlarmTypes=["MetricAlarm", "CompositeAlarm"])
        machines = sorted((m["name"], m["stateMachineArn"])
                          for m in self.items(self.call("stepfunctions", "list_state_machines"), "stateMachines"))
        self.call("logs", "describe_log_groups")
        # shortcut: the default event bus only; add list_event_buses and EventBusName= when custom buses matter
        rules = sorted(r["Name"] for r in self.items(self.call("events", "list_rules"), "Rules"))
        self.each(lambda r: self.call("events", "list_targets_by_rule", Rule=r), rules)
        instances = []
        if self.region in self.session.get_available_regions("connect"):
            instances = sorted(i["Id"] for i in self.items(self.call("connect", "list_instances"), "InstanceSummaryList"))
            self.each(lambda i: self.call("connect", "list_instance_attributes", InstanceId=i), instances)
            # shortcut: list_metrics only returns flows with data in the last 14 days, so older flow errors are missed
            self.each(lambda i: self.call("cloudwatch", "list_metrics", Namespace="AWS/Connect", MetricName="ContactFlowFatalErrors",
                                          Dimensions=[{"Name": "InstanceId", "Value": i}]), instances)
        self.call("scheduler", "list_schedules")
        self.call("pipes", "list_pipes")

        buckets = sorted(b["Name"] for b in self.items(self.call("s3", "list_buckets"), "Buckets"))
        located = self.each(lambda b: self.call("s3", "get_bucket_location", Bucket=b), buckets)
        here = [r["params"]["Bucket"] for r in located if r["status"] == "ok"
                and bucket_region(r["pages"][0].get("LocationConstraint")) == self.region]
        for operation in ("get_bucket_lifecycle_configuration", "get_bucket_versioning",
                          "get_bucket_notification_configuration"):
            self.each(lambda b, op=operation: self.call("s3", op, Bucket=b), here)

        clusters = sorted(self.items(self.call("ecs", "list_clusters"), "clusterArns"))
        for start in range(0, len(clusters), 100):
            self.call("ecs", "describe_clusters", clusters=clusters[start:start + 100], include=["SETTINGS"])
        definitions = set()
        for cluster in clusters:
            services = sorted(self.items(self.call("ecs", "list_services", cluster=cluster), "serviceArns"))
            for start in range(0, len(services), 10):
                described = self.call("ecs", "describe_services", cluster=cluster, services=services[start:start + 10])
                definitions |= {s["taskDefinition"] for s in self.items(described, "services") if s.get("taskDefinition")}
        self.each(lambda d: self.call("ecs", "describe_task_definition", taskDefinition=d), sorted(definitions))
        balancers = self.items(self.call("elbv2", "describe_load_balancers"), "LoadBalancers")
        groups = sorted(g["TargetGroupArn"] for g in self.items(self.call("elbv2", "describe_target_groups"), "TargetGroups"))
        self.each(lambda g: self.call("elbv2", "describe_target_health", TargetGroupArn=g), groups)
        for operation in ("describe_instances", "describe_volumes", "describe_addresses"):
            self.call("ec2", operation)
        self.costs()

        # daily buckets start at midnight UTC, so a value's date is the day it happened
        start = (self.now - timedelta(days=WINDOW_DAYS - 1)).strftime("%Y-%m-%dT00:00:00Z")
        end = self.now.strftime("%Y-%m-%dT%H:%M:%SZ")
        for event in CREATE_EVENTS:
            self.call("cloudtrail", "lookup_events", StartTime=start, EndTime=end,
                      LookupAttributes=[{"AttributeKey": "EventName", "AttributeValue": event}])
        apis = [("rest", a["id"], a["name"]) for a in self.items(self.find("apigateway", "get_rest_apis"), "items")]
        # shortcut: WebSocket APIs publish other metrics (IntegrationError, ExecutionError); not reviewed
        apis += [("http", a["ApiId"], a["Name"]) for a in self.items(self.find("apigatewayv2", "get_apis"), "Items")
                 if a.get("ProtocolType") == "HTTP"]
        self.metrics(names, queue_names, aliases, balancers, topics, start, end, rules, instances, machines, apis, streamed)
        return identity, queues

    def find(self, service, operation):
        return next(c for c in self.calls if (c["service"], c["operation"]) == (service, operation))

    def costs(self):
        enrolment = self.call("cost-optimization-hub", "list_enrollment_statuses")
        # an account that never opted in is refused with AccessDenied, so ask only when enrolled
        if any(item.get("status") == "Active" for item in self.items(enrolment, "items")):
            self.call("cost-optimization-hub", "list_recommendations", filter={"regions": [self.region]})
        if self.cost:
            first = self.now.date().replace(day=1)
            start = (first - timedelta(days=80)).replace(day=1)
            self.call("ce", "get_cost_and_usage", TimePeriod={"Start": start.isoformat(), "End": first.isoformat()},
                      Granularity="MONTHLY", Metrics=["UnblendedCost"], GroupBy=[{"Type": "DIMENSION", "Key": "SERVICE"}],
                      Filter={"And": [{"Dimensions": {"Key": "REGION", "Values": [self.region]}},
                                      {"Not": {"Dimensions": {"Key": "RECORD_TYPE", "Values": ["Credit", "Refund"]}}}]})

    def metrics(self, functions, queues, aliases, balancers, topics, start, end, rules=(), instances=(), machines=(),
                apis=(), streamed=()):
        wanted = [(namespace, metric, stat, name, [{"Name": dimension, "Value": name}])
                  for namespace, dimension, names, metrics in (("AWS/Lambda", "FunctionName", functions, LAMBDA_METRICS),
                                                                ("AWS/SQS", "QueueName", queues, SQS_METRICS),
                                                                ("AWS/Events", "RuleName", rules, EVENTS_METRICS))
                  for name in names for metric, stat in metrics]
        wanted += [("AWS/Lambda", "IteratorAge", "Maximum", name, [{"Name": "FunctionName", "Value": name}]) for name in streamed]
        wanted += [("AWS/States", metric, stat, name, [{"Name": "StateMachineArn", "Value": arn}])
                   for name, arn in machines for metric, stat in STATES_METRICS]
        # shortcut: REST API metrics are by name, so two REST APIs with one name share them (CloudWatch merges them too)
        wanted += [("AWS/ApiGateway", label, "Sum", name, [{"Name": API_METRICS[kind][0], "Value": name if kind == "rest" else api_id}],
                    metric)
                   for kind, api_id, name in apis for label, metric in API_METRICS[kind][1]]
        wanted += [("AWS/Connect", metric, stat, instance, [{"Name": "InstanceId", "Value": instance},
                                                            {"Name": "MetricGroup", "Value": group}])
                   for instance in instances for group, metric, stat in CONNECT_METRICS]
        # one series per flow, all under the instance's label: review.py adds them up by day
        wanted += [("AWS/Connect", "ContactFlowFatalErrors", "Sum", instance, metric["Dimensions"])
                   for instance in instances
                   for metric in sorted((m for c in self.calls if c["operation"] == "list_metrics"
                                         and c["params"]["Dimensions"][0]["Value"] == instance
                                         for m in self.items(c, "Metrics")), key=lambda m: json.dumps(m, sort_keys=True))]
        wanted += [("AWS/Lambda", "ProvisionedConcurrencyUtilization", "Maximum", f"{fn}:{qualifier}",
                    [{"Name": "FunctionName", "Value": fn}, {"Name": "Resource", "Value": f"{fn}:{qualifier}"}])
                   for fn, qualifier in aliases]
        # whether an alarm topic delivered anything: a confirmed subscriber is a route, not proof anyone was told
        wanted += [("AWS/SNS", metric, "Sum", arn.rsplit(":", 1)[-1], [{"Name": "TopicName", "Value": arn.rsplit(":", 1)[-1]}])
                   for arn in topics for metric in ("NumberOfNotificationsDelivered", "NumberOfNotificationsFailed")]
        for lb in sorted(balancers, key=lambda b: b["LoadBalancerArn"]):
            if lb.get("Type") in LB_METRICS:
                namespace, metric = LB_METRICS[lb["Type"]]
                suffix = lb["LoadBalancerArn"].split(":loadbalancer/", 1)[-1]
                wanted.append((namespace, metric, "Sum", suffix, [{"Name": "LoadBalancer", "Value": suffix}]))
        queries = [{"Id": f"m{i}", "Label": f"{namespace}|{metric}|{stat}|{name}", "ReturnData": True,
                    "MetricStat": {"Metric": {"Namespace": namespace, "MetricName": cloudwatch_name[0] if cloudwatch_name else metric,
                                              "Dimensions": dimensions},
                                   "Period": 86400, "Stat": stat}}
                   for i, (namespace, metric, stat, name, dimensions, *cloudwatch_name) in enumerate(wanted)]
        for chunk in range(0, len(queries), 500):
            self.call("cloudwatch", "get_metric_data", MetricDataQueries=queries[chunk:chunk + 500],
                      StartTime=start, EndTime=end, ScanBy="TimestampAscending")


def list_regions(session):
    """Resource counts per enabled region from one cheap call per service, and bucket regions."""
    try:
        regions = sorted(r["RegionName"] for r in session.client("ec2", region_name="us-east-1").describe_regions()["Regions"])
    except ClientError:
        regions = session.get_available_regions("lambda")
    probes = (("lambda", "list_functions", {"MaxItems": 50}, "Functions"), ("sqs", "list_queues", {"MaxResults": 50}, "QueueUrls"),
              ("ecs", "list_clusters", {"maxResults": 50}, "clusterArns"), ("logs", "describe_log_groups", {"limit": 50}, "logGroups"),
              ("ec2", "describe_instances", {"MaxResults": 50}, "Reservations"),
              ("elbv2", "describe_load_balancers", {"PageSize": 50}, "LoadBalancers"),
              ("stepfunctions", "list_state_machines", {"maxResults": 50}, "stateMachines"))
    columns = [service for service, _, _, _ in probes]

    # clients are made here, not in the threads: a boto3 session is not thread-safe
    clients = {(service, region): session.client(service, region_name=region)
               for region in regions for service, _, _, _ in probes}

    def count(region):
        row = {}
        for service, operation, params, key in probes:
            try:
                found = len(getattr(clients[service, region], operation)(**params).get(key, []))
                row[service] = f"{found}+" if found == 50 else str(found)
            except (ClientError, botocore.exceptions.BotoCoreError) as error:
                code = getattr(error, "response", {}).get("Error", {}).get("Code", type(error).__name__)
                row[service] = "denied" if code in DENIED else "?"
        return region, row

    s3 = session.client("s3")
    try:
        buckets = [b["Name"] for b in s3.list_buckets().get("Buckets", [])]
    except (ClientError, botocore.exceptions.BotoCoreError) as error:
        buckets = []
        print(f"s3: buckets not listed ({getattr(error, 'response', {}).get('Error', {}).get('Code', type(error).__name__)})")

    def where(bucket):
        try:
            return bucket_region(s3.get_bucket_location(Bucket=bucket).get("LocationConstraint"))
        except ClientError:
            return "?"

    with ThreadPoolExecutor(max_workers=8) as pool:
        rows = dict(pool.map(count, regions))
        located = list(pool.map(where, buckets))
    print(f"{'region':16} " + " ".join(f"{c:>13}" for c in columns + ["s3"]))
    for region in sorted(set(regions) | set(located)):
        row = rows.get(region, {})
        cells = [row.get(s, "-") for s in columns] + [str(located.count(region))]
        if any(c not in ("0", "-") for c in cells):
            print(f"{region:16} " + " ".join(f"{c:>13}" for c in cells))
    print("Regions not listed hold none of these. Review each listed region with --region.")
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--list-regions", action="store_true", help="count resources per region and exit")
    parser.add_argument("--region", action="append")
    parser.add_argument("--profile")
    parser.add_argument("--role-arn", help="assume this role first (read-only)")
    parser.add_argument("--out", type=Path)
    parser.add_argument("--cost", action="store_true", help="read spend by service from Cost Explorer ($0.01 per region)")
    args = parser.parse_args(argv)
    if not args.list_regions and not (args.region and args.out):
        parser.error("--region and --out are required unless --list-regions")

    session = boto3.Session(profile_name=args.profile)
    if args.role_arn:
        session = assumed(session, args.role_arn)
    if args.list_regions:
        return list_regions(session)
    now = datetime.now(timezone.utc).replace(second=0, microsecond=0)
    args.out.mkdir(parents=True, exist_ok=True)
    for region in args.region:
        collector = Collector(session, region, now, cost=args.cost)
        identity, _ = collector.run()
        if identity["status"] != "ok":
            print(f"{region}: cannot identify the caller: {identity.get('message')}", file=sys.stderr)
            return 2
        account = identity["pages"][0]["Account"]
        calls = sorted(collector.calls, key=lambda c: (c["service"], c["operation"],
                                                      json.dumps(c["params"], sort_keys=True, default=str)))
        snapshot = {"schema": SCHEMA, "account": account, "region": region, "collected_at": now.isoformat(),
                    "window_days": WINDOW_DAYS, "caller": identity["pages"][0]["Arn"],
                    "tools": {"boto3": boto3.__version__, "botocore": botocore.__version__}, "calls": calls}
        path = args.out / f"snapshot-{account}-{region}-{now.strftime('%Y%m%dT%H%MZ')}.json"
        path.write_text(json.dumps(snapshot, indent=1, sort_keys=True, default=str) + "\n", encoding="utf-8")
        counts = {}
        for call in calls:
            counts[call["status"]] = counts.get(call["status"], 0) + 1
        print(f"{region}: {len(calls)} calls {counts} -> {path}")
        failed = {}
        for call in calls:
            if call["status"] in ("denied", "error"):
                key = (call["status"], call["service"], call["operation"], call.get("code", ""))
                failed[key] = failed.get(key, 0) + 1
        for (status, service, operation, code), count in sorted(failed.items()):
            print(f"  {status:6} {service}:{operation} {code} x{count}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
