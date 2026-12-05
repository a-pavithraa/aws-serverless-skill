"""aws-account-review tests. Offline: they read the redacted sandbox snapshots in
tests/fixtures/account-review/snapshots, collected from the planted fixture (sandbox/main.tf)."""

import contextlib
import copy
import html
import io
import json
import random
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from urllib.parse import parse_qs, urlsplit

from botocore.exceptions import ClientError

REPO = Path(__file__).resolve().parents[2]
SCRIPTS = REPO / "skills" / "aws-account-review" / "scripts"
FIXTURE = REPO / "tests" / "fixtures" / "account-review"
sys.path.insert(0, str(SCRIPTS))
sys.path.insert(0, str(FIXTURE))

import collect  # noqa: E402
import render  # noqa: E402
import review  # noqa: E402
import score  # noqa: E402
import serve  # noqa: E402


def snapshot(name):
    return json.loads((FIXTURE / "snapshots" / f"{name}.json").read_text(encoding="utf-8"))


def deny(data, service, operation):
    for call in data["calls"]:
        if call["service"] == service and call["operation"] == operation:
            call.update(status="denied", code="AccessDenied", pages=[])
    return data


def inject(data, service, operation, pages, status="ok", **params):
    data["calls"] = [c for c in data["calls"] if (c["service"], c["operation"]) != (service, operation)]
    data["calls"].append({"service": service, "operation": operation, "params": params, "status": status, "pages": pages})
    return data


def keys(report, rule=None):
    return {(f["rule"], f["name"]) for f in report["findings"] if rule in (None, f["rule"])}


class PlantedFixtureTest(unittest.TestCase):
    def test_every_planted_finding_and_nothing_else(self):
        for caller in ("admin", "client_shaped"):
            with self.subTest(caller=caller):
                result = score.score(review.build(snapshot(caller)), caller)
                self.assertEqual((result["missed"], result["unexpected"], result["owner_misses"]), ([], [], []))

    def test_denied_subscriptions_are_unverified_not_passes(self):
        report = review.build(snapshot("client_shaped"))
        unverified = [f for f in report["findings"] if f["status"] == "UNVERIFIED"]
        self.assertEqual({f["name"] for f in unverified}, {"arv-alerts", "arv-nobody"})
        self.assertIn("sns:list_subscriptions_by_topic", {row["api"] for row in report["coverage"]})

    def test_cron_with_a_trigger_is_never_idle(self):
        report = review.build(snapshot("admin"))
        self.assertNotIn(("IDLE", "arv-cron"), keys(report))
        self.assertIn(("IDLE", "arv-orphan"), keys(report))


class BlindnessTest(unittest.TestCase):
    def test_no_metrics_means_no_idle_claim_that_needs_traffic(self):
        report = review.build(deny(snapshot("admin"), "cloudwatch", "get_metric_data"))
        self.assertEqual({"volume", "address"}, {f["type"] for f in report["findings"] if f["rule"] == "IDLE"})
        self.assertIn("cloudwatch:get_metric_data", {row["api"] for row in report["coverage"]})

    def test_no_alarms_means_no_observability_claim(self):
        report = review.build(deny(snapshot("admin"), "cloudwatch", "describe_alarms"))
        claimed = {f["rule"] for f in report["findings"]} & {"LAMBDA_NOT_OBSERVED", "DLQ_NOT_OBSERVED", "ECS_NOT_OBSERVED"}
        self.assertEqual(claimed, set())

    def test_idle_says_when_stack_membership_came_from_tags_only(self):
        report = review.build(snapshot("client_shaped"))
        [idle_queue] = [f for f in report["findings"] if f["rule"] == "IDLE" and f["name"] == "arv-stack-queue"]
        self.assertIn("stack membership from tags only", idle_queue["detail"])


class DenialPropertyTest(unittest.TestCase):
    """Whatever subset of calls is denied, the review neither crashes nor claims what it could not see."""

    def test_random_denials_are_reported_and_never_claimed(self):
        base = snapshot("admin")
        operations = sorted({(c["service"], c["operation"]) for c in base["calls"]} - {("sts", "get_caller_identity")})
        for seed in range(50):
            rng = random.Random(seed)
            denied = {op for op in operations if rng.random() < 0.3}
            with self.subTest(seed=seed, denied=sorted(denied)):
                data = copy.deepcopy(base)
                for op in denied:
                    deny(data, *op)
                report = review.build(data)
                render.page(report)
                self.assertLessEqual({f"{s}:{o}" for s, o in denied}, {row["api"] for row in report["coverage"]})
                rules = {(f["rule"], f["type"]) for f in report["findings"]}
                if ("cloudwatch", "get_metric_data") in denied:
                    self.assertFalse({r for r, _ in rules} & {"LAMBDA_ERRORS", "LAMBDA_THROTTLES", "SQS_MESSAGE_AGE"})
                if ("cloudwatch", "describe_alarms") in denied:
                    self.assertFalse({r for r, _ in rules} & {"LAMBDA_NOT_OBSERVED", "DLQ_NOT_OBSERVED", "ECS_NOT_OBSERVED"})
                if denied & set(review.TRIGGER_CALLS):
                    self.assertFalse(rules & {("IDLE", "function"), ("IDLE", "queue")})


class ObservabilityTest(unittest.TestCase):
    def alarm(self, data, name):
        for call in data["calls"]:
            for page in call["pages"]:
                for alarm in page.get("MetricAlarms", []):
                    if alarm["AlarmName"] == name:
                        return alarm
        raise KeyError(name)

    def test_an_alarm_without_data_for_a_week_while_the_function_ran_reaches_nobody(self):
        data = snapshot("admin")
        self.alarm(data, "arv-good-errors").update(StateValue="INSUFFICIENT_DATA", StateUpdatedTimestamp="2026-11-01T00:00:00+00:00")
        [finding] = [f for f in review.build(data)["findings"] if f["name"] == "arv-good" and f["rule"] == "LAMBDA_NOT_OBSERVED"]
        self.assertIn("no data since 2026-11-01", finding["detail"])

    def test_an_alarm_waiting_for_its_first_data_is_still_coverage(self):
        data = snapshot("admin")
        self.alarm(data, "arv-good-errors").update(StateValue="INSUFFICIENT_DATA", StateUpdatedTimestamp="2026-12-01T00:00:00+00:00")
        self.assertNotIn(("LAMBDA_NOT_OBSERVED", "arv-good"), keys(review.build(data)))

    def test_without_task_definitions_containers_are_not_judged(self):
        report = review.build(deny(snapshot("admin"), "ecs", "describe_task_definition"))
        self.assertEqual(keys(report, "ECS_NO_LOGS"), set())
        self.assertIn("ecs:describe_task_definition", {row["api"] for row in report["coverage"]})

    def test_a_queue_falling_behind_while_its_consumer_fails_is_one_investigation(self):
        data = snapshot("admin")
        for call in data["calls"]:
            for page in call["pages"]:
                for result in page.get("MetricDataResults", []):
                    if result["Label"] == "AWS/SQS|ApproximateAgeOfOldestMessage|Maximum|arv-orders":
                        result["Values"] = [300000.0] * len(result["Values"])
        report = review.build(data)
        orders = next(g for g in report["workloads"] if any(r["name"] == "arv-orders" for r in g["resources"]))
        [note] = orders["notes"]
        self.assertTrue(note["text"].startswith("Check the consumer first. arv-orders feeds arv-worker"))
        self.assertEqual({"SQS_MESSAGE_AGE", "LAMBDA_ERRORS"}, {rule for rule, _ in note["evidence"]})
        self.assertIn("Check the consumer first", render.page(report))


class RecencyTest(unittest.TestCase):
    def test_a_failure_older_than_a_week_is_history_not_an_incident(self):
        data = snapshot("admin")
        for call in data["calls"]:
            for page in call["pages"]:
                for result in page.get("MetricDataResults", []):
                    if result["Label"].endswith("|arv-failing"):
                        result["Timestamps"] = ["2026-10-01T00:00:00+00:00" for _ in result["Timestamps"]]
        report = review.build(data)
        failing = {f["rule"]: f for f in report["findings"] if f["name"] == "arv-failing"}
        self.assertEqual((2, 2), (failing["LAMBDA_ERRORS"]["tier"], failing["LAMBDA_NOT_OBSERVED"]["tier"]))
        self.assertIn("last 2026-10-01 (65 day(s) before the snapshot)", failing["LAMBDA_ERRORS"]["detail"])
        page = render.page(report)
        self.assertIn("failed earlier in the last 90 days (last on 1 Oct) and still has no alarm", page)


class Ec2Test(unittest.TestCase):
    def test_an_instance_stopped_for_a_month_bills_its_disks(self):
        data = snapshot("admin")
        inject(data, "ec2", "describe_instances", [{"Reservations": [{"Instances": [
            {"InstanceId": "i-old", "State": {"Name": "stopped"}, "Tags": [{"Key": "Name", "Value": "arv-old-box"}],
             "StateTransitionReason": "User initiated (2026-09-01 10:00:00 GMT)",
             "BlockDeviceMappings": [{"Ebs": {"VolumeId": "vol-root"}}]},
            {"InstanceId": "i-new", "State": {"Name": "stopped"}, "StateTransitionReason": "User initiated (2026-12-01 10:00:00 GMT)"},
            {"InstanceId": "i-run", "State": {"Name": "running"}, "StateTransitionReason": ""}]}]}])
        volumes = [{"VolumeId": "vol-root", "Size": 50, "VolumeType": "gp2", "State": "in-use",
                    "Attachments": [{"InstanceId": "i-old"}]}]
        inject(data, "ec2", "describe_volumes", [{"Volumes": volumes}])
        report = review.build(data)
        [stopped] = [f for f in report["findings"] if f["type"] == "instance"]
        self.assertEqual(("IDLE", "arv-old-box", 5.0), (stopped["rule"], stopped["name"], stopped["monthly"]))
        self.assertIn("stopped since 2026-09-01; its 50 GB", stopped["detail"])
        box = next(g for g in report["workloads"] if any(r["name"] == "arv-old-box" for r in g["resources"]))
        self.assertIn("vol-root is attached to arv-old-box", render.connections(box))


class FalseIdleTest(unittest.TestCase):
    def test_the_log_group_of_an_aws_managed_function_is_not_orphaned(self):
        data = snapshot("admin")
        arn = "arn:aws:lambda:us-west-2:111122223333:function:aws-quicksetup-patch"
        functions = next(c for c in data["calls"] if c["operation"] == "list_functions")
        functions["pages"][0]["Functions"].append({"FunctionName": "aws-quicksetup-patch", "FunctionArn": arn})
        groups = next(c for c in data["calls"] if c["operation"] == "describe_log_groups")
        groups["pages"][0]["logGroups"].append({"logGroupName": "/aws/lambda/aws-quicksetup-patch", "storedBytes": 10,
                                                "arn": "arn:aws:logs:us-west-2:111122223333:log-group:/aws/lambda/aws-quicksetup-patch:*"})
        self.assertNotIn(("IDLE", "/aws/lambda/aws-quicksetup-patch"), keys(review.build(data)))

    def test_a_cluster_a_rule_runs_tasks_on_is_not_idle(self):
        data = snapshot("admin")
        cluster = "arn:aws:ecs:us-west-2:111122223333:cluster/arv-batch"
        clusters = next(c for c in data["calls"] if c["operation"] == "describe_clusters")
        clusters["pages"][0]["clusters"].append({"clusterArn": cluster, "clusterName": "arv-batch"})
        self.assertIn(("IDLE", "arv-batch"), keys(review.build(copy.deepcopy(data))))
        rules = next(c for c in data["calls"] if c["operation"] == "list_rules")
        rules["pages"][0]["Rules"].append({"Name": "arv-nightly", "State": "ENABLED",
                                           "Arn": "arn:aws:events:us-west-2:111122223333:rule/arv-nightly"})
        data["calls"].append({"service": "events", "operation": "list_targets_by_rule", "params": {"Rule": "arv-nightly"},
                              "status": "ok", "pages": [{"Targets": [{"Id": "batch", "Arn": cluster}]}]})
        self.assertNotIn(("IDLE", "arv-batch"), keys(review.build(data)))


class LoadBalancerTest(unittest.TestCase):
    def test_empty_is_waste_and_unhealthy_targets_are_an_incident(self):
        empty = {f["rule"]: f for f in review.build(snapshot("admin"))["findings"] if f["name"] == "arv-lb-empty"}
        self.assertEqual((5, 16.43), (empty["ELB_NO_TARGETS"]["tier"], empty["ELB_NO_TARGETS"]["monthly"]))
        self.assertIn("find what calls it before deleting", empty["ELB_NO_TARGETS"]["detail"])  # the planted curl
        data = snapshot("admin")
        for call in data["calls"]:
            if call["operation"] == "describe_target_health":
                call["pages"] = [{"TargetHealthDescriptions": [{"Target": {"Id": "i-0abc", "Port": 80},
                                                                "TargetHealth": {"State": "unhealthy"}}]}]
        found = {f["rule"]: f for f in review.build(data)["findings"] if f["name"] == "arv-lb-empty"}
        self.assertEqual({"ELB_NO_HEALTHY_TARGET", "ELB_NOT_OBSERVED"}, set(found))  # it has traffic and no error alarm
        failing = found["ELB_NO_HEALTHY_TARGET"]
        self.assertEqual(1, failing["tier"])
        self.assertIn("1 target(s), none healthy (unhealthy)", failing["detail"])


class DeliveryTest(unittest.TestCase):
    """A confirmed subscriber is a route; only the topic's delivery metrics show a message left AWS."""

    @staticmethod
    def without_sns(data):
        """The fixture has real deliveries; each test sets its own."""
        for call in data["calls"]:
            if call["operation"] == "get_metric_data":
                for page in call["pages"]:
                    page["MetricDataResults"] = [r for r in page.get("MetricDataResults", []) if not r["Label"].startswith("AWS/SNS|")]
        return data

    def build(self, delivered, failed):
        data = self.without_sns(snapshot("admin"))
        call = next(c for c in data["calls"] if c["operation"] == "get_metric_data")
        call["pages"].append({"MetricDataResults": [
            {"Label": f"AWS/SNS|{metric}|Sum|arv-alerts", "Timestamps": ["2026-12-04T00:00:00Z"] if value else [],
             "Values": [value] if value else []}
            for metric, value in (("NumberOfNotificationsDelivered", delivered), ("NumberOfNotificationsFailed", failed))]})
        return {f["rule"]: f for f in review.build(data)["findings"] if f["name"] == "arv-worker"}

    def test_the_route_is_reported_with_what_the_topic_delivered(self):
        self.assertIn("the topic delivered 2 notification(s) in the window", self.build(2, 0)["LAMBDA_ERRORS"]["detail"])
        quiet = self.build(0, 0)["LAMBDA_ERRORS"]
        self.assertEqual(3, quiet["tier"])
        self.assertIn("no delivery from the topic in the window: check the alarm fired", quiet["detail"])

    def test_deliveries_settle_a_route_whose_subscribers_cannot_be_read(self):
        data = self.without_sns(deny(snapshot("admin"), "sns", "list_subscriptions_by_topic"))
        call = next(c for c in data["calls"] if c["operation"] == "get_metric_data")
        call["pages"].append({"MetricDataResults": [
            {"Label": "AWS/SNS|NumberOfNotificationsDelivered|Sum|arv-alerts", "Timestamps": ["2026-12-04T00:00:00Z"], "Values": [5.0]},
            {"Label": "AWS/SNS|NumberOfNotificationsFailed|Sum|arv-alerts", "Timestamps": [], "Values": []}]})
        findings = review.build(data)["findings"]
        worker = {f["rule"]: f for f in findings if f["name"] == "arv-worker"}
        self.assertEqual(3, worker["LAMBDA_ERRORS"]["tier"])
        self.assertIn("subscribers cannot be read, but the topic delivered 5 notification(s)", worker["LAMBDA_ERRORS"]["detail"])
        topic = next(f for f in findings if f["rule"] == "ALARM_TOPIC_UNVERIFIED" and f["name"] == "arv-alerts")
        self.assertIn("delivered 5 notification(s) in the window, so someone was subscribed", topic["detail"])

    def test_a_topic_whose_deliveries_all_fail_reaches_nobody(self):
        found = self.build(0, 3)
        self.assertEqual(1, found["LAMBDA_ERRORS"]["tier"])
        self.assertIn("deliveries in the window all failed", found["LAMBDA_NOT_OBSERVED"]["detail"])


class ScopeTest(unittest.TestCase):
    """A team names its product in words; the review finds it, scopes to it, and says what is missing around it."""

    def test_find_turns_words_into_scopes(self):
        for caller in ("admin", "client_shaped"):
            with self.subTest(caller=caller):
                rv = review.Review(review.Snapshot(snapshot(caller)))
                found = review.find_scopes(rv, rv.workloads(), "arv desk")
                self.assertEqual("tag:Project=arv-desk", found[0][0])
                self.assertIn("arv-desk-legacy", found[-1][1])  # named like it, but nothing ties it to the product
                self.assertEqual([], review.find_scopes(rv, rv.workloads(), "nothing like this"))

    def test_a_tag_scope_takes_what_links_to_it_and_flags_it_untagged(self):
        for caller in ("admin", "client_shaped"):
            with self.subTest(caller=caller):
                report = review.build(snapshot(caller), scope="tag:Project=arv-desk")
                names = {f["name"] for f in report["findings"]}
                self.assertNotIn("arv-desk-legacy", names)
                self.assertFalse(names & {"arv-good", "arv-orders", "arv-worker"})
                self.assertEqual({"arv-desk-jobs-dlq", "/aws/lambda/arv-desk-api"},
                                 {f["name"] for f in report["findings"] if f["rule"] == "TAG_MISSING"})
                self.assertIn(("dynamodb table", 1), report["scope"]["unreviewed"])
                page = render.page(report)
                self.assertIn("Scoped to tag Project=arv-desk", page)
                self.assertIn("Tagged but not reviewed by this skill", page)

    def test_monitoring_coverage_shows_each_missing_signal(self):
        report = review.build(snapshot("admin"), scope="tag:Project=arv-desk")
        rows = {r["name"]: {c[0]: c[1] for c in r["cells"]} for r in report["monitoring"]}
        self.assertEqual("gap", rows["arv-desk-api"]["Failure alarm"])
        self.assertEqual("gap", rows["arv-desk-api"]["Logs kept"])
        self.assertEqual("gap", rows["arv-desk-jobs"]["Backlog alarm"])
        self.assertEqual("ok", rows["arv-desk-jobs"]["Dead-letter queue"])
        self.assertEqual("gap", rows["arv-desk-jobs"]["Its DLQ alarmed"])
        self.assertNotIn("arv-desk-jobs-dlq", rows)  # a DLQ is a column of its queue, not a row
        good = {r["name"]: r for r in review.build(snapshot("admin"))["monitoring"]}["arv-good"]
        self.assertEqual({"ok"}, {c[1] for c in good["cells"]} - {"n/a"})
        self.assertIn("Monitoring coverage", render.summary(report))

    def test_by_tag_writes_one_report_per_team_and_an_index(self):
        with tempfile.TemporaryDirectory() as tmp:
            index = Path(tmp) / "teams.html"
            self.assertEqual(0, review.main([str(FIXTURE / "snapshots" / "admin.json"), "--by-tag", "Project",
                                             "--html", str(index)]))
            self.assertTrue((Path(tmp) / "teams-arv-desk.html").is_file())
            self.assertIn("Scoped to tag Project=arv-desk", (Path(tmp) / "teams-arv-desk.md").read_text(encoding="utf-8"))
            self.assertIn('href="teams-arv-desk.html"', index.read_text(encoding="utf-8"))

    def test_denied_calls_become_the_access_to_ask_for(self):
        self.assertEqual("elasticloadbalancing:DescribeTargetHealth", review.iam_action("elbv2", "describe_target_health"))
        self.assertEqual("tag:GetResources", review.iam_action("resourcegroupstaggingapi", "get_resources"))
        self.assertEqual("apigateway:GET", review.iam_action("apigatewayv2", "get_apis"))
        policy = render.access_policy(review.build(snapshot("client_shaped")))
        for action in ("sns:ListSubscriptionsByTopic", "cloudformation:DescribeStacks"):
            self.assertIn(action, policy)
        self.assertEqual("", render.access_policy(review.build(snapshot("admin"))))


def metrics(data, results):
    """Add metric results as one more get_metric_data call, as a later chunk would arrive."""
    data["calls"].append({"service": "cloudwatch", "operation": "get_metric_data", "params": {"chunk": len(data["calls"])},
                          "status": "ok", "pages": [{"MetricDataResults": results}]})
    return data


class EventBridgeConnectTest(unittest.TestCase):
    INSTANCE = "arn:aws:connect:us-west-2:111122223333:instance/inst-1"

    def test_a_rule_that_cannot_deliver_and_tells_nobody_is_at_risk(self):
        data = metrics(snapshot("admin"), [
            {"Label": "AWS/Events|Invocations|Sum|arv-cron", "Timestamps": ["2026-12-03T00:00:00Z"], "Values": [4.0]},
            {"Label": "AWS/Events|FailedInvocations|Sum|arv-cron", "Timestamps": ["2026-12-03T00:00:00Z"], "Values": [4.0]}])
        report = review.build(data)
        cron = {f["rule"]: f for f in report["findings"] if f["type"] == "event_rule" and f["name"] == "arv-cron"}
        self.assertEqual({"EVENTS_FAILED": 1, "EVENTS_NOT_OBSERVED": 1, "EVENTS_TARGET_NO_DLQ": 4},
                         {rule: f["tier"] for rule, f in cron.items()})
        self.assertIn("4 event(s) not delivered on 1 day(s)", cron["EVENTS_FAILED"]["detail"])
        self.assertIn("FailedInvocations --dimensions Name=RuleName,Value=arv-cron", cron["EVENTS_NOT_OBSERVED"]["fix_command"])
        row = next(r for r in report["monitoring"] if r["name"] == "arv-cron" and r["type"] == "event_rule")
        self.assertEqual("at risk", row["grade"])

    def test_a_dormant_rule_is_not_live_but_its_missing_dead_letter_queue_is_still_reported(self):
        report = review.build(snapshot("admin"))
        self.assertEqual({"EVENTS_TARGET_NO_DLQ"}, {f["rule"] for f in report["findings"] if f["name"] == "arv-cron"
                                                    and f["type"] == "event_rule"})
        self.assertFalse([r for r in report["monitoring"] if r["name"] == "arv-cron" and r["type"] == "event_rule"])

    def connect(self, logs="false", alarm=False):
        data = snapshot("admin")
        data["calls"] += [
            {"service": "connect", "operation": "list_instances", "params": {}, "status": "ok", "pages": [{"InstanceSummaryList": [
                {"Id": "inst-1", "Arn": self.INSTANCE, "InstanceAlias": "arv-cc", "InstanceStatus": "ACTIVE"}]}]},
            {"service": "connect", "operation": "list_instance_attributes", "params": {"InstanceId": "inst-1"}, "status": "ok",
             "pages": [{"Attributes": [{"AttributeType": "CONTACTFLOW_LOGS", "Value": logs}]}]}]
        label = "AWS/Connect|ContactFlowFatalErrors|Sum|inst-1"
        metrics(data, [{"Label": "AWS/Connect|CallsPerInterval|Maximum|inst-1", "Timestamps": ["2026-12-02T00:00:00Z"], "Values": [1.0]},
                       {"Label": label, "Timestamps": ["2026-12-02T00:00:00Z"], "Values": [1.0]},  # flow A
                       {"Label": label, "Timestamps": ["2026-12-02T00:00:00Z"], "Values": [2.0]}])  # flow B, same day
        if alarm:
            alarms = next(c for c in data["calls"] if c["operation"] == "describe_alarms")
            alarms["pages"][0]["MetricAlarms"].append({
                "AlarmName": "cc-quota", "AlarmArn": "arn:aws:cloudwatch:us-west-2:111122223333:alarm:cc-quota",
                "MetricName": "CallsBreachingConcurrencyQuota", "Dimensions": [{"Name": "InstanceId", "Value": "inst-1"}],
                "ActionsEnabled": True, "AlarmActions": ["arn:aws:lambda:us-west-2:111122223333:function:pager"]})
        return review.build(data)

    def test_a_contact_center_whose_flows_fail_unwatched(self):
        report = self.connect()
        found = {f["rule"]: f for f in report["findings"] if f["arn"] == self.INSTANCE}
        self.assertEqual({"CONNECT_FAILURES": 1, "CONNECT_NOT_OBSERVED": 1, "CONNECT_FLOW_LOGS": 4},
                         {rule: f["tier"] for rule, f in found.items()})
        self.assertIn("3 ContactFlowFatalErrors on 1 day(s)", found["CONNECT_FAILURES"]["detail"])  # both flows counted
        self.assertIn("--instance-id inst-1 --attribute-type CONTACTFLOW_LOGS --value true", found["CONNECT_FLOW_LOGS"]["fix_command"])
        self.assertEqual("at risk", next(r["grade"] for r in report["monitoring"] if r["arn"] == self.INSTANCE))

    def test_an_alarmed_contact_center_with_flow_logs_is_good(self):
        report = self.connect(logs="true", alarm=True)
        found = {f["rule"]: f for f in report["findings"] if f["arn"] == self.INSTANCE}
        self.assertEqual({"CONNECT_FAILURES": 3}, {rule: f["tier"] for rule, f in found.items()})
        self.assertEqual("good", next(r["grade"] for r in report["monitoring"] if r["arn"] == self.INSTANCE))
        summary = render.summary(report, "")
        self.assertIn("## Hygiene rating", summary)
        self.assertIn("- Done well: failure alarm on 1 of 1 Connect instances", summary)


ACCOUNT = "us-west-2:111122223333"
NOT_OBSERVED = ("LAMBDA_NOT_OBSERVED", "arv-alarm-no-action")


def alarms_call(data):
    return next(c for c in data["calls"] if c["operation"] == "describe_alarms")


class AlertRouteTest(unittest.TestCase):
    """An alarm without actions still reaches someone through a composite alarm or an EventBridge rule."""

    def composite(self, data, rule, actions):
        alarms_call(data)["pages"][0].setdefault("CompositeAlarms", []).append(
            {"AlarmName": "arv-composite", "AlarmRule": rule, "ActionsEnabled": True, "AlarmActions": actions,
             "AlarmArn": f"arn:aws:cloudwatch:{ACCOUNT}:alarm:arv-composite"})
        return data

    def alarm_rule(self, data, pattern, targets=True):
        rules = next(c for c in data["calls"] if c["operation"] == "list_rules")
        rules["pages"][0]["Rules"].append({"Name": "arv-pager", "State": "ENABLED", "EventPattern": json.dumps(pattern),
                                           "Arn": f"arn:aws:events:{ACCOUNT}:rule/arv-pager"})
        data["calls"].append({"service": "events", "operation": "list_targets_by_rule", "params": {"Rule": "arv-pager"},
                              "status": "ok", "pages": [{"Targets": [{"Id": "pd", "Arn": "arn:aws:sqs:us-west-2:111122223333:pd"}]
                                                         if targets else []}]})
        return data

    def test_a_composite_with_an_action_routes_its_children(self):
        self.assertIn(NOT_OBSERVED, keys(review.build(snapshot("admin"))))
        alerts = f"arn:aws:sns:{ACCOUNT}:arv-alerts"
        data = self.composite(snapshot("admin"), 'ALARM("arv-alarm-no-action-errors") OR ALARM(arv-dead-topic-errors)', [alerts])
        report = review.build(data)
        self.assertNotIn(NOT_OBSERVED, keys(report))
        self.assertNotIn(("LAMBDA_NOT_OBSERVED", "arv-dead-topic"), keys(report))  # its own topic has no subscriber
        row = next(r for r in report["monitoring"] if r["name"] == "arv-alarm-no-action")
        self.assertEqual("delivered", row["route"])

    def test_a_composite_without_an_action_routes_nothing(self):
        data = self.composite(snapshot("admin"), 'ALARM("arv-alarm-no-action-errors")', [])
        self.assertIn(NOT_OBSERVED, keys(review.build(data)))

    def test_an_eventbridge_rule_on_alarm_state_changes_routes_the_alarms_it_matches(self):
        pattern = {"source": ["aws.cloudwatch"], "detail-type": ["CloudWatch Alarm State Change"]}
        for detail, routed in (({}, True), ({"alarmName": ["arv-alarm-no-action-errors"]}, True),
                               ({"alarmName": [{"prefix": "arv-alarm-"}]}, True), ({"alarmName": ["something-else"]}, False)):
            with self.subTest(detail=detail):
                data = self.alarm_rule(snapshot("admin"), {**pattern, **({"detail": detail} if detail else {})})
                self.assertEqual(not routed, NOT_OBSERVED in keys(review.build(data)))
        data = self.alarm_rule(snapshot("admin"), pattern, targets=False)
        self.assertIn(NOT_OBSERVED, keys(review.build(data)))


class StepFunctionsApiStreamTest(unittest.TestCase):
    MACHINE = f"arn:aws:states:{ACCOUNT}:stateMachine:arv-flow"
    API = "arn:aws:apigateway:us-west-2::/apis/a1b2c3"

    def machine(self, alarm=False):
        data = snapshot("admin")
        inject(data, "stepfunctions", "list_state_machines",
               [{"stateMachines": [{"name": "arv-flow", "stateMachineArn": self.MACHINE, "type": "STANDARD"}]}])
        metrics(data, [{"Label": "AWS/States|ExecutionsStarted|Sum|arv-flow", "Timestamps": ["2026-12-03T00:00:00Z"], "Values": [5.0]},
                       {"Label": "AWS/States|ExecutionsFailed|Sum|arv-flow", "Timestamps": ["2026-12-03T00:00:00Z"], "Values": [2.0]},
                       {"Label": "AWS/States|ExecutionsTimedOut|Sum|arv-flow", "Timestamps": ["2026-12-03T00:00:00Z"], "Values": [1.0]}])
        if alarm:
            alarms_call(data)["pages"][0]["MetricAlarms"].append({
                "AlarmName": "arv-flow-failed", "AlarmArn": f"arn:aws:cloudwatch:{ACCOUNT}:alarm:arv-flow-failed",
                "MetricName": "ExecutionsFailed", "Dimensions": [{"Name": "StateMachineArn", "Value": self.MACHINE}],
                "ActionsEnabled": True, "AlarmActions": [f"arn:aws:sns:{ACCOUNT}:arv-alerts"]})
        return review.build(data)

    def test_failed_executions_with_no_alarm_are_tier_1(self):
        report = self.machine()
        found = {f["rule"]: f for f in report["findings"] if f["arn"] == self.MACHINE}
        self.assertEqual({"SFN_FAILED": 1, "SFN_NOT_OBSERVED": 1}, {rule: f["tier"] for rule, f in found.items()})
        self.assertIn("3 execution(s) failed or timed out on 1 day(s)", found["SFN_FAILED"]["detail"])
        self.assertIn(f"Name=StateMachineArn,Value={self.MACHINE}", found["SFN_NOT_OBSERVED"]["fix_command"])
        self.assertIn("ExecutionsFailed (sum)", found["SFN_FAILED"]["series"])
        self.assertEqual({"SFN_FAILED": 3}, {f["rule"]: f["tier"] for f in self.machine(alarm=True)["findings"]
                                             if f["arn"] == self.MACHINE})

    def api(self):
        data = snapshot("admin")
        inject(data, "apigatewayv2", "get_apis", [{"Items": [{"ApiId": "a1b2c3", "Name": "arv-http", "ProtocolType": "HTTP"},
                                                             {"ApiId": "ws1", "Name": "arv-ws", "ProtocolType": "WEBSOCKET"}]}])
        metrics(data, [{"Label": "AWS/ApiGateway|Count|Sum|arv-http", "Timestamps": ["2026-12-04T00:00:00Z"], "Values": [10.0]},
                       {"Label": "AWS/ApiGateway|5XXError|Sum|arv-http", "Timestamps": ["2026-12-04T00:00:00Z"], "Values": [4.0]}])
        policy = next(c for c in data["calls"] if c["operation"] == "get_policy" and c["params"]["FunctionName"] == "arv-good")
        statements = json.loads(policy["pages"][0]["Policy"])
        statements["Statement"].append({"Effect": "Allow", "Principal": {"Service": "apigateway.amazonaws.com"},
                                        "Condition": {"ArnLike": {"AWS:SourceArn": "arn:aws:execute-api:us-west-2:111122223333:a1b2c3/*/*/"}}})
        policy["pages"][0]["Policy"] = json.dumps(statements)
        return review.build(data)

    def test_an_http_api_answering_with_5xx_unwatched_is_tier_1_and_joins_its_function(self):
        report = self.api()
        found = {f["rule"]: f for f in report["findings"] if f["arn"] == self.API}
        self.assertEqual({"APIGW_5XX": 1, "APIGW_NOT_OBSERVED": 1}, {rule: f["tier"] for rule, f in found.items()})
        self.assertIn("4 5xx responses in 10 requests", found["APIGW_5XX"]["detail"])
        self.assertIn("--metric-name 5xx --dimensions Name=ApiId,Value=a1b2c3", found["APIGW_NOT_OBSERVED"]["fix_command"])
        self.assertIn("--metric-name 5xx", found["APIGW_5XX"]["repro"])
        self.assertFalse([f for f in report["findings"] if f["name"] == "arv-ws"])  # WebSocket APIs are not reviewed
        workload = next(g for g in report["workloads"] if any(r["arn"] == self.API for r in g["resources"]))
        self.assertIn("arv-good", {r["name"] for r in workload["resources"]})

    def stream(self, mapping, age_ms=0.0):
        data = snapshot("admin")
        esm = next(c for c in data["calls"] if c["operation"] == "list_event_source_mappings")
        esm["pages"][0]["EventSourceMappings"].append({
            "UUID": "u-1", "State": "Enabled", "FunctionArn": f"arn:aws:lambda:{ACCOUNT}:function:arv-good",
            "EventSourceArn": "arn:aws:dynamodb:us-west-2:111122223333:table/arv-t/stream/2026-12-01T00:00:00.000", **mapping})
        metrics(data, [{"Label": "AWS/Lambda|IteratorAge|Maximum|arv-good", "Timestamps": ["2026-12-02T00:00:00Z"], "Values": [age_ms]}])
        return {f["rule"]: f for f in review.build(data)["findings"] if f["name"] == "arv-good"}

    def test_a_stream_trigger_that_retries_forever_and_falls_behind(self):
        found = self.stream({"MaximumRetryAttempts": -1}, age_ms=20 * 3600 * 1000)
        self.assertEqual(4, found["STREAM_NO_FAILURE_HANDLING"]["tier"])
        self.assertIn("--uuid u-1", found["STREAM_NO_FAILURE_HANDLING"]["repro"])
        self.assertTrue(found["STREAM_NO_FAILURE_HANDLING"]["detail"].startswith("arv-t stream: unlimited retries"))
        self.assertEqual(3, found["STREAM_ITERATOR_AGE"]["tier"])  # arv-good's alarm reaches a subscriber
        self.assertIn("20.0 h after it was written", found["STREAM_ITERATOR_AGE"]["detail"])

    def test_a_bounded_stream_trigger_that_keeps_up_has_no_finding(self):
        for mapping in ({"MaximumRetryAttempts": 3}, {"MaximumRecordAgeInSeconds": 3600},
                        {"DestinationConfig": {"OnFailure": {"Destination": "arn:aws:sqs:us-west-2:111122223333:q"}}}):
            with self.subTest(mapping=mapping):
                found = self.stream(mapping, age_ms=1000.0)
                self.assertFalse({"STREAM_NO_FAILURE_HANDLING", "STREAM_ITERATOR_AGE"} & set(found))


class ReviewFindingsFixTest(unittest.TestCase):
    """Defects an outside review found on a real client report (PR #5)."""
    REGION = "us-west-2:111122223333"

    def instances(self, data, *instances):
        inject(data, "ec2", "describe_instances", [{"Reservations": [{"Instances": [
            {"InstanceId": i, "State": {"Name": "running"}, "Tags": [{"Key": "Name", "Value": n}]} for i, n in instances]}]}])
        return data

    def test_owner_line_reads_as_a_sentence(self):
        self.assertEqual("Owner unknown: no owner tag, stack or CloudTrail creator; a decision records the real one.",
                         render.owner_note({"owner": "unknown", "owner_source": ""}))
        self.assertIn("creator (name says test);", render.owner_note({"owner": "unknown", "owner_source": "name says test"}))
        self.assertEqual("Likely owner from tag owner; a decision records the real one.",
                         render.owner_note({"owner": "team-a", "owner_source": "tag owner"}))

    def test_a_pill_shows_its_own_findings_tier_and_a_task_counts_each_tier(self):
        report = review.build(snapshot("admin"))
        tracing = next(f for f in report["findings"] if f["rule"] == "LAMBDA_TRACING")
        group = next(g for g in report["workloads"] if any(r["arn"] == tracing["arn"] for r in g["resources"]))
        self.assertIn(f'pill t4" href="#f-{render.anchor("LAMBDA_TRACING" + tracing["arn"])}"',
                      render.workload_section(group, report["rules"]))
        items = [f for f in report["findings"] if f["rule"] == "LAMBDA_NOT_OBSERVED"]
        tiers = {f["tier"] for f in items}
        self.assertEqual({1, 2}, tiers)
        html = render.action_section("LAMBDA_NOT_OBSERVED", items)
        self.assertIn(f"{sum(f['tier'] == 1 for f in items)} failing, nobody alerted; "
                      f"{sum(f['tier'] == 2 for f in items)} nobody would be alerted", html)
        self.assertEqual(len(items), html.count('<td class="name"><span class="dot'))

    def test_names_differing_in_case_or_punctuation_get_different_anchors(self):
        names = ("Lambda-logs-backup", "lambda-logs-backup", "lambda logs backup")
        self.assertEqual(3, len({render.anchor(n) for n in names}))
        self.assertEqual("lambda-logs-backup", render.anchor("lambda-logs-backup"))

    def test_aws_services_and_instances_are_not_owners(self):
        self.assertTrue(review.person("jane", {"type": "IAMUser"}))
        for username, identity in (("i-0aaf39775d56f8efb", {"type": "AssumedRole"}),
                                   ("ElasticLoadBalancing", {"type": "AssumedRole", "sessionContext": {"sessionIssuer": {
                                       "arn": "arn:aws:iam::1:role/aws-service-role/x/AWSServiceRoleForElasticLoadBalancing"}}}),
                                   ("lambda.amazonaws.com", {"type": "AWSService"})):
            with self.subTest(username=username):
                self.assertFalse(review.person(username, identity))

    def test_a_workload_is_named_after_the_instance_not_its_volume(self):
        data = self.instances(snapshot("admin"), ("i-1", "wazuh"))
        inject(data, "ec2", "describe_volumes", [{"Volumes": [{"VolumeId": "vol-0385f369d7e639ee3", "Size": 8, "VolumeType": "gp3",
                                                               "State": "in-use", "Attachments": [{"InstanceId": "i-1"}]}]}])
        r = review.Review(review.Snapshot(data))
        self.assertEqual("wazuh", r.workloads()[f"arn:aws:ec2:{self.REGION}:instance/i-1"])

    def test_a_load_balancer_in_front_of_several_services_joins_none_of_them(self):
        def labels(targets):
            data = self.instances(snapshot("admin"), *[(t, t) for t in targets])
            for call in data["calls"]:
                if call["operation"] == "describe_target_health":
                    call["pages"] = [{"TargetHealthDescriptions": [{"Target": {"Id": t}, "TargetHealth": {"State": "healthy"}}
                                                                   for t in targets]}]
            r = review.Review(review.Snapshot(data))
            return r.workloads(), {t: f"arn:aws:ec2:{self.REGION}:instance/{t}" for t in targets}

        shared, arns = labels(["i-a", "i-b"])
        self.assertNotEqual(shared[arns["i-a"]] or "a", shared[arns["i-b"]] or "b")
        single, arns = labels(["i-a"])
        self.assertEqual("arv-lb-empty", single[arns["i-a"]])  # one target: the balancer and it are one workload

    def test_not_alarm_in_a_composite_routes_nothing(self):
        data = snapshot("admin")
        alarms_call(data)["pages"][0]["CompositeAlarms"] = [{
            "AlarmName": "arv-quiet", "AlarmRule": 'NOT ALARM("arv-alarm-no-action-errors")', "ActionsEnabled": True,
            "AlarmActions": [f"arn:aws:sns:{self.REGION}:arv-alerts"]}]
        self.assertIn(NOT_OBSERVED, keys(review.build(data)))

    def test_an_alarm_on_the_services_target_group_watches_it(self):
        data = snapshot("admin")
        group = f"arn:aws:elasticloadbalancing:{self.REGION}:targetgroup/arv-svc/0123456789abcdef"
        for call in data["calls"]:
            for page in call["pages"] if call["operation"] == "describe_services" else []:
                for service in page.get("services", []):
                    if service["serviceName"] == "arv-plain-svc":
                        service["loadBalancers"] = [{"targetGroupArn": group}]
        self.assertIn(("ECS_NOT_OBSERVED", "arv-plain-svc"), keys(review.build(copy.deepcopy(data))))
        alarms_call(data)["pages"][0]["MetricAlarms"].append({
            "AlarmName": "arv-svc-unhealthy", "AlarmArn": f"arn:aws:cloudwatch:{self.REGION}:alarm:arv-svc-unhealthy",
            "MetricName": "UnHealthyHostCount", "ActionsEnabled": True, "AlarmActions": [f"arn:aws:sns:{self.REGION}:arv-alerts"],
            "Dimensions": [{"Name": "TargetGroup", "Value": "targetgroup/arv-svc/0123456789abcdef"},
                           {"Name": "LoadBalancer", "Value": "app/arv/1"}]})
        self.assertNotIn(("ECS_NOT_OBSERVED", "arv-plain-svc"), keys(review.build(data)))

    def test_rest_apis_sharing_a_name_are_not_judged(self):
        data = snapshot("admin")
        inject(data, "apigateway", "get_rest_apis", [{"items": [{"id": "r1", "name": "arv-dup"}, {"id": "r2", "name": "arv-dup"}]}])
        metrics(data, [{"Label": "AWS/ApiGateway|Count|Sum|arv-dup", "Timestamps": ["2026-12-04T00:00:00Z"], "Values": [10.0]},
                       {"Label": "AWS/ApiGateway|5XXError|Sum|arv-dup", "Timestamps": ["2026-12-04T00:00:00Z"], "Values": [9.0]}])
        report = review.build(data)
        self.assertFalse([f for f in report["findings"] if f["name"] == "arv-dup"])
        self.assertEqual({"unknown"}, {r["cells"][0][1] for r in report["monitoring"] if r["name"] == "arv-dup"})

    def test_one_error_is_singular(self):
        data = snapshot("admin")
        for call in data["calls"]:
            for page in call["pages"] if call["operation"] == "get_metric_data" else []:
                for result in page.get("MetricDataResults", []):
                    if result["Label"] == "AWS/Lambda|Errors|Sum|arv-failing":
                        result["Timestamps"], result["Values"] = ["2026-12-04T00:00:00Z"], [1.0]
                    if result["Label"] == "AWS/Lambda|Invocations|Sum|arv-failing":
                        result["Timestamps"], result["Values"] = ["2026-12-04T00:00:00Z"], [5.0]
        [errors] = [f for f in review.build(data)["findings"] if f["rule"] == "LAMBDA_ERRORS" and f["name"] == "arv-failing"]
        self.assertTrue(errors["detail"].startswith("1 error in 5 invocations"), errors["detail"])

    def test_one_box_per_trigger_and_back_links_stay_in_the_drawing(self):
        fn, queue = f"arn:aws:lambda:{self.REGION}:function:arv-a", f"arn:aws:sqs:{self.REGION}:arv-q"
        rule_arn = f"arn:aws:events:{self.REGION}:rule/Event_RDSStart"
        edges = [[rule_arn, fn, "invokes (events.amazonaws.com)"], ["rule:Event_RDSStart", fn, "triggers"],
                 [queue, fn, "triggers"], [fn, queue, "destination OnFailure"]]
        group = {"name": "arv-a", "resources": [{"arn": fn, "name": "arv-a", "type": "function", "tier": None, "rules": []},
                                                 {"arn": queue, "name": "arv-q", "type": "queue", "tier": None, "rules": []}],
                 "edges": edges, "outside": {ref: review.outside_label(ref) for ref in (rule_arn, "rule:Event_RDSStart")}}
        svg = render.flow(group)
        self.assertEqual(1, svg.count(">rule Event_RDSStart</text>"))
        width, height = (int(v) for v in re.search(r'viewBox="0 0 (\d+) (\d+)"', svg).groups())
        for path in re.findall(r'<path d="M([^"]+)"', svg):
            numbers = [float(n) for n in re.findall(r"-?\d+(?:\.\d+)?", path)]
            self.assertTrue(all(0 <= x <= width for x in numbers[0::2]) and all(0 <= y <= height for y in numbers[1::2]), path)
        alone = {"name": render.ALONE, "stacks": [], "resources": [], "edges": [[rule_arn, fn, "triggers"]]}
        self.assertNotIn("Linked by", render.reason(alone))


class ServeTest(unittest.TestCase):
    """serve.py: the owner messages the agent from the report; poll hands it over; reply answers into the page."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.report = self.tmp / "report.html"
        built = review.build(snapshot("admin"))
        self.report.write_text(render.page(built), encoding="utf-8")
        self.finding = next(f for f in built["findings"] if f["status"] == "FAIL")
        started = threading.Event()

        def ready(url, server, stop):
            self.url, self.server, self.stop = url, server, stop
            started.set()

        with contextlib.redirect_stdout(io.StringIO()):
            self.thread = threading.Thread(target=serve.start, args=(self.report,), kwargs={"ready": ready}, daemon=True)
            self.thread.start()
        self.assertTrue(started.wait(10))
        self.origin = self.url.split("/?")[0]

    def tearDown(self):
        self.stop.set()
        self.thread.join(10)
        shutil.rmtree(self.tmp, ignore_errors=True)

    def request(self, path, body=None, **headers):
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(self.origin + path, data=data, method="POST" if data else "GET")
        for name, value in {"Content-Type": "application/json", "Origin": self.origin,
                            "X-Review-Token": parse_qs(urlsplit(self.url).query)["t"][0], **headers}.items():
            if value is not None:
                req.add_header(name, value)
        try:
            with urllib.request.urlopen(req, timeout=10) as response:
                return response.status, response.read().decode("utf-8")
        except urllib.error.HTTPError as error:
            with error:
                return error.code, error.read().decode("utf-8")

    def poll(self, timeout=0.3):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = serve.poll(self.report, timeout=timeout, every=0.05)
        return code, json.loads(out.getvalue())

    def ask(self, intent="question", note="why?"):
        return {"kind": "finding", "finding": f"{self.finding['rule']} {self.finding['arn']}", "intent": intent, "note": note}

    def conversation(self):
        status, body = self.request("/conversation")
        self.assertEqual(200, status)
        return json.loads(body)

    def test_the_served_page_has_the_agent_panel_and_the_file_alone_does_not_show_it(self):
        status, page = self.request("/?t=" + parse_qs(urlsplit(self.url).query)["t"][0])
        self.assertEqual(200, status)
        self.assertIn("<script>window.REVIEW_AGENT = {", page)
        self.assertNotIn("<script>window.REVIEW_AGENT = {", self.report.read_text(encoding="utf-8"))
        self.assertIn('<aside id="agent-panel" aria-label="Conversation with the agent" hidden>', page)  # the script shows it
        self.assertIn('class="btn agent send-baseline" type="button" hidden', page)
        self.assertIn('data-intent="fix">Suggest a fix</button>', page)
        self.assertEqual(403, self.request("/")[0])
        self.assertEqual(403, self.request("/?t=wrong")[0])
        self.assertEqual(403, self.request("/conversation", **{"X-Review-Token": "wrong"})[0])

    def test_a_message_reaches_the_agent_once_and_its_answer_reaches_the_page(self):
        sent = {"text": "  Start with the worst one. ", "items": [self.ask(note="  Did a retry finish it? "), self.ask("fix", "")]}
        self.assertEqual(200, self.request("/send", sent)[0])
        [entry] = self.conversation()["entries"]
        self.assertEqual(0, self.conversation()["seen"])  # sent, not yet seen
        code, out = self.poll()
        self.assertEqual(0, code)
        [message] = out["messages"]
        self.assertEqual(("owner", "Start with the worst one."), (message["from"], message["text"]))
        self.assertEqual([("question", "Did a retry finish it?", self.finding["title"]), ("fix", "", self.finding["title"])],
                         [(i["intent"], i["note"], i["title"]) for i in message["items"]])
        self.assertEqual(entry["seq"], self.conversation()["seen"])  # the page shows it as seen
        self.assertEqual(3, self.poll()[0])  # read once; the next poll waits for something new
        with contextlib.redirect_stdout(io.StringIO()):
            serve.main(["reply", str(self.report), "--text", "It retried and failed.", "--to", str(entry["seq"])])
        answer = self.conversation()["entries"][-1]
        self.assertEqual(("agent", entry["seq"], "It retried and failed."), (answer["from"], answer["to"], answer["text"]))
        self.assertEqual(3, self.poll()[0])  # the agent's own answer does not wake it
        with self.assertRaises(SystemExit):
            serve.reply(self.report, "to nothing", to=99)

    def test_decisions_arrive_in_the_baseline_format(self):
        entry = {"id": self.finding["rule"], "root": "111122223333:us-west-2", "resource": self.finding["arn"],
                 "owner": "team-a", "reason": "accept until: migrating, TICKET-1", "expires": "2027-01-31"}
        self.assertEqual(200, self.request("/send", {"text": "", "items": [{"kind": "decisions", "findings": [entry]}]})[0])
        self.assertEqual([entry], self.poll()[1]["messages"][0]["items"][0]["findings"])

    def test_selected_text_arrives_with_where_it_is_and_the_note(self):
        finding = f"{self.finding['rule']} {self.finding['arn']}"
        notes = [{"kind": "annotation", "quote": " Nobody is" + chr(10) + " alerted ", "where": "Start here", "finding": "", "note": " Why? "},
                 {"kind": "annotation", "quote": "no alarm", "where": "All findings", "finding": finding, "note": "Which one?"}]
        self.assertEqual(200, self.request("/send", {"text": "", "items": notes})[0])
        self.assertEqual([("Nobody is alerted", "Why?", ""), ("no alarm", "Which one?", finding)],
                         [(i["quote"], i["note"], i["finding"]) for i in self.poll()[1]["messages"][0]["items"]])
        for bad in ({**notes[0], "note": " "}, {**notes[0], "quote": ""}, {**notes[0], "quote": "x" * 1001},
                    {**notes[1], "finding": "IDLE arn:aws:sqs:us-west-2:1:invented"}, {**notes[0], "run": "aws s3 rb"}):
            with self.subTest(bad=str(bad)[:60]):
                self.assertEqual(400, self.request("/send", {"text": "", "items": [bad]})[0])

    def test_ask_why_sits_only_on_the_unalerted_failures_and_the_agents_conclusions(self):
        page = self.report.read_text(encoding="utf-8")
        buttons = re.findall(r'class="btn agent ask-why" type="button" hidden data-quote="([^"]*)" data-finding="([^"]*)"', page)
        self.assertEqual(1, len(buttons))  # this report has no conclusions; BriefTest covers theirs
        header = page.split("<h1>", 1)[1].split("</header>", 1)[0]
        self.assertIn("ask-why", header.split('<tr class="t1">', 1)[1].split("</tr>", 1)[0])
        quote, finding = buttons[0]
        self.assertIn("failing, nobody alerted", html.unescape(quote))
        note = {"kind": "annotation", "quote": html.unescape(quote), "where": "Report headline", "finding": html.unescape(finding),
                "note": "Why does the report say this? What is it based on, and what would change it?"}
        self.assertEqual(200, self.request("/send", {"text": "", "items": [note]})[0])

    def test_the_page_knows_whether_a_poll_is_waiting(self):
        self.assertFalse(self.conversation()["listening"])
        waiting = threading.Thread(target=self.poll, kwargs={"timeout": 1.5})
        waiting.start()
        time.sleep(0.5)
        self.assertTrue(self.conversation()["listening"])
        waiting.join(10)
        self.assertFalse(self.conversation()["listening"])  # an ended poll leaves nothing behind

    def test_checks_can_go_to_the_agent_and_changes_cannot(self):
        page = self.report.read_text(encoding="utf-8")
        lines = re.findall(r'<div class="cmdline">(.*?)</div>', page)
        checks = [x for x in lines if "run-check" in x]
        self.assertTrue(checks)
        self.assertFalse([x for x in lines if "run-check" in x and not x.startswith(("<span class=small>Check</span>", "<code>"))])
        self.assertTrue(all("run-check" not in x for x in lines if "put-" in x or "delete" in x or "set-" in x))
        for container in re.findall(r'(?:<li|<details class="task fold"[^>]*?) data-finding="([^"]*)"', page):
            rule, _, arn = html.unescape(container).partition(" ")
            self.assertIn((rule, arn), serve.findings_in(page))

    def test_only_the_page_may_send_and_only_about_findings_in_the_report(self):
        good = {"text": "", "items": [self.ask()]}
        entry = {"id": self.finding["rule"], "root": "r", "resource": self.finding["arn"], "owner": "", "reason": "x",
                 "expires": "2027-01-31"}
        for body, headers, status in (
                (good, {"Origin": "http://evil.example"}, 403), (good, {"Origin": None}, 403),
                (good, {"X-Review-Token": "wrong"}, 403), (good, {"Host": "evil.example"}, 403),
                ({"text": "", "items": [{**self.ask(), "finding": "IDLE arn:aws:sqs:us-west-2:1:invented"}]}, {}, 400),
                ({"text": "", "items": [self.ask(note=" ")]}, {}, 400), ({"text": " ", "items": []}, {}, 400),
                ({"text": "", "items": [{**self.ask(), "run": "aws sqs purge-queue"}]}, {}, 400),
                ({"text": "", "items": [self.ask("apply")]}, {}, 400),
                ({"text": "", "items": [{"kind": "decisions", "findings": [entry]}]}, {}, 400),
                ({"text": "x", "items": [], "command": "aws s3 rb"}, {}, 400),
                ({"text": "x", "items": [self.ask()] * 51}, {}, 400)):
            with self.subTest(body=str(body)[:60], headers=headers):
                self.assertEqual(status, self.request("/send", body, **headers)[0])
        self.assertEqual([], self.poll()[1]["messages"])

    def test_poll_says_when_the_report_is_not_served(self):
        self.stop.set()
        self.thread.join(10)
        code, out = self.poll(timeout=0)
        self.assertEqual((3, []), (code, out["messages"]))
        self.assertIn("not being served", out["why"])


class StandaloneSkillTest(unittest.TestCase):
    def test_the_skill_runs_without_the_harness_beside_it(self):
        with tempfile.TemporaryDirectory() as tmp:
            skill = Path(tmp) / "aws-account-review"
            shutil.copytree(SCRIPTS.parent, skill, ignore=shutil.ignore_patterns("__pycache__"))
            run = [sys.executable, "-I", str(skill / "scripts" / "review.py"), str(FIXTURE / "snapshots" / "admin.json"),
                   "--html", str(Path(tmp) / "r.html")]
            done = subprocess.run(run, capture_output=True, text=True, stdin=subprocess.DEVNULL)
            self.assertEqual(0, done.returncode, done.stderr)
            (Path(tmp) / "b.json").write_text(json.dumps({"findings": [{"id": "IDLE"}]}), encoding="utf-8")
            done = subprocess.run(run + ["--baseline", str(Path(tmp) / "b.json")], capture_output=True, text=True,
                                  stdin=subprocess.DEVNULL)
            self.assertNotEqual(0, done.returncode)
            self.assertIn("--baseline needs the aws-iac-team-harness skill", done.stderr)


class SharedLoadBalancerTest(unittest.TestCase):
    def test_a_scope_reaches_its_load_balancer_but_not_the_other_products_behind_it(self):
        rv = review.Review(review.Snapshot(snapshot("admin")))
        lb = next(a for a, r in rv.resources.items() if r["type"] == "load_balancer" and r["name"] == "arv-lb-idle")
        mine, theirs, disk = (next(a for a, r in rv.resources.items() if r["name"] == n)
                              for n in ("arv-desk-api", "arv-good", "arv-idle-volume"))
        rv.edges += [(lb, mine, "routes to"), (lb, theirs, "routes to"), (disk, theirs, "attached to")]
        members = review.reach_from(rv, {mine})
        self.assertIn(lb, members)
        self.assertNotIn(theirs, members)
        self.assertNotIn(disk, members)


class BriefTest(unittest.TestCase):
    """The agent's reply, in the report the owner reads, under the same rules as notes."""

    def brief(self, report, **change):
        cite = next(f["id"] for f in report["findings"] if f["name"] == "arv-desk-jobs" and f["rule"] == "SQS_NOT_OBSERVED")
        decision = {"title": "Nothing alerts when arv-desk-jobs backs up", "observed": "No backlog alarm (snapshot 2026-12-04).",
                    "matters": "A stalled consumer goes unseen until messages expire.", "unknown": "Whether the team watches it another way.",
                    "check": "aws cloudwatch describe-alarms --region us-west-2 --alarm-name-prefix arv-desk",
                    "cites": [cite], "author": "claude-opus-5-5", **change}
        return {"decisions": [decision], "question": {"text": "Who gets the call if arv-desk stops at 2 a.m.?", "author": "claude-opus-5-5"}}

    def test_decisions_open_the_report_linked_to_their_evidence(self):
        plain = review.build(snapshot("admin"), scope="tag:Project=arv-desk")
        report = review.build(snapshot("admin"), scope="tag:Project=arv-desk", brief=self.brief(plain))
        page = render.page(report)
        self.assertLess(page.index("What the agent concluded"), page.index("Do these first"))
        self.assertIn("Nothing alerts when arv-desk-jobs backs up", page)
        self.assertIn("Who gets the call if arv-desk stops at 2 a.m.?", page)
        self.assertIn("What the agent concluded", render.summary(report))
        self.assertNotIn("What the agent concluded", render.page(plain))
        brief = page.split("What the agent concluded", 1)[1].split("Do these first")[0]
        [(quote, finding)] = re.findall(r'data-quote="([^"]*)" data-finding="([^"]*)">Ask why</button>', brief)
        self.assertTrue(html.unescape(quote).startswith("Nothing alerts when arv-desk-jobs backs up."))
        rule, _, arn = html.unescape(finding).partition(" ")
        self.assertIn((rule, arn), serve.findings_in(page))  # the conclusion's evidence, so the agent starts there

    def test_bad_decisions_are_refused(self):
        plain = review.build(snapshot("admin"))
        for change in ({"cites": ["IDLE arn:aws:lambda:us-west-2:111122223333:function:none"]},
                       {"check": "aws sqs purge-queue --queue-url x"},
                       {"check": "aws sqs list-queues; rm -rf ~"}):
            with self.subTest(change=change), self.assertRaises(ValueError):
                review.build(snapshot("admin"), brief=self.brief(plain, **change))
        four = self.brief(plain)
        four["decisions"] *= 4
        with self.assertRaises(ValueError):
            review.build(snapshot("admin"), brief=four)


class InvestigationRequestTest(unittest.TestCase):
    def test_failures_carry_a_request_built_from_their_evidence(self):
        report = review.build(snapshot("admin"))
        errors = next(f for f in report["findings"] if f["rule"] == "LAMBDA_ERRORS" and f["name"] == "arv-worker")
        text = render.investigation(errors, report["account"], report["region"], "2026-12-04")
        for part in ("Investigate arv-worker (function)", errors["detail"], "did a retry finish the work?", errors["repro"]):
            self.assertIn(part, text)
        page = render.page(report)
        failures = [f for f in report["findings"] if f["rule"] in render.QUESTIONS]
        self.assertEqual(len(failures), page.count(">Copy investigation request</button>"))
        self.assertIn("Investigation request: Investigate", render.summary(report))


class NotesTest(unittest.TestCase):
    def note(self, report, **change):
        orders = report["workloads"][0]
        cites = [f["id"] for f in report["findings"] if f["name"] == "arv-orders-dlq"]
        return {"workload": orders["name"], "happened": "Three orders failed in arv-worker and moved to the DLQ today.",
                "uncertain": "Whether the worker fails on every message or only these three.",
                "check": "aws logs filter-log-events --region us-west-2 --log-group-name /aws/lambda/arv-worker --filter-pattern ERROR",
                "cites": cites, "author": "claude-opus-5-5", **change}

    def test_evidence_names_the_worst_workloads_with_dated_findings(self):
        report = review.build(snapshot("admin"))
        evidence = review.evidence(report)
        self.assertEqual("arv-orders", evidence["workloads"][0]["workload"])
        worker = next(f for f in evidence["workloads"][0]["findings"] if f["resource"] == "arv-worker")
        self.assertEqual("2026-12-05", worker["last_seen"])
        self.assertIn("arv-orders triggers arv-worker", evidence["workloads"][0]["links"])

    def test_a_valid_note_is_rendered_labelled_with_its_evidence(self):
        plain = review.build(snapshot("admin"))
        report = review.build(snapshot("admin"), notes=[self.note(plain)])
        page = render.page(report)
        self.assertIn("Written by claude-opus-5-5", page)
        self.assertIn("filter-log-events --region us-west-2", page)
        self.assertEqual(page, render.page(review.build(snapshot("admin"), notes=[self.note(plain)])))

    def test_notes_that_invent_evidence_or_change_the_account_are_refused(self):
        plain = review.build(snapshot("admin"))
        for change in ({"cites": ["LAMBDA_ERRORS arn:aws:lambda:us-west-2:111122223333:function:invented"]}, {"cites": []},
                       {"check": "aws sqs purge-queue --queue-url x"}, {"check": "aws sqs list-queues; rm -rf ~"},
                       {"check": "aws sqs list-queues --region x\naws sqs delete-queue --queue-url x"},
                       {"workload": "nowhere"}, {"happened": "x" * 901}, {"extra": "field"}):
            with self.subTest(change=str(change)[:60]):
                with self.assertRaises(ValueError):
                    review.build(snapshot("admin"), notes=[self.note(plain, **change)])


class CostTest(unittest.TestCase):
    def test_spend_savings_and_log_storage(self):
        data = snapshot("admin")
        for call in data["calls"]:
            for page in call["pages"]:
                for group in page.get("logGroups", []):
                    if group["logGroupName"] == "/aws/lambda/arv-no-retention":
                        group["storedBytes"] = 5_000_000_000
        months = [("2026-09-01", "2026-10-01", {"AWS Lambda": "1.5", "Amazon Simple Queue Service": "0.004"}),
                  ("2026-10-01", "2026-11-01", {"AWS Lambda": "2.25"})]
        inject(data, "ce", "get_cost_and_usage", [{"ResultsByTime": [
            {"TimePeriod": {"Start": s, "End": e}, "Estimated": False,
             "Groups": [{"Keys": [k], "Metrics": {"UnblendedCost": {"Amount": v, "Unit": "USD"}}} for k, v in groups.items()]}
            for s, e, groups in months]}])
        inject(data, "cost-optimization-hub", "list_enrollment_statuses", [{"items": [{"status": "Active"}]}])
        inject(data, "cost-optimization-hub", "list_recommendations", [{"items": [
            {"recommendationId": "r1", "resourceArn": "arn:aws:lambda:us-west-2:111122223333:function:arv-good",
             "currentResourceType": "LambdaFunction", "actionType": "Rightsize", "estimatedMonthlySavings": 0.4, "currencyCode": "USD"},
            {"recommendationId": "r2", "resourceId": "nat-1", "currentResourceType": "NatGateway", "actionType": "Delete",
             "estimatedMonthlySavings": 32.85, "currencyCode": "USD"}]}])
        report = review.build(data)
        cost = report["cost"]
        self.assertEqual([["AWS Lambda", [1.5, 2.25]]], cost["spend"]["rows"])
        self.assertEqual((["r2", "r1"], 33.25), ([r["id"] for r in cost["hub"]["recommendations"]], cost["hub"]["savings"]))
        self.assertEqual((5.0, 0.15), (cost["logs"]["never_gb"], cost["logs"]["never_usd"]))
        retention = next(f for f in report["findings"] if f["rule"] == "LOG_RETENTION" and f["name"].endswith("arv-no-retention"))
        self.assertIn("about $0.15 a month", retention["detail"])
        page = render.page(report)
        self.assertIn('<th class="num">$2.25</th>', page)  # the month's total; sub-cent services are left out
        self.assertIn("get-recommendation --region us-east-1 --recommendation-id r2", page)

    def test_an_account_that_never_enrolled_is_told_so_not_called_blind(self):
        data = inject(snapshot("admin"), "cost-optimization-hub", "list_enrollment_statuses", [{"items": []}])
        report = review.build(data)
        self.assertEqual("not enrolled", report["cost"]["hub"]["status"])
        self.assertIn("not enrolled in Cost Optimization Hub", render.page(report))

    def test_spend_is_read_only_when_asked(self):
        data = snapshot("admin")
        data["calls"] = [c for c in data["calls"] if c["service"] != "ce"]
        report = review.build(data)
        self.assertEqual("not collected", report["cost"]["spend"]["status"])
        self.assertIn("Collect with <code>--cost</code>", render.page(report))


class SecurityTest(unittest.TestCase):
    def prowler(self, check, status="FAIL", region="us-west-2", account="111122223333", severity="High"):
        return {"status_code": status, "severity": severity, "time_dt": "2026-12-03T17:46:57",
                "metadata": {"event_code": check, "product": {"version": "5.54.0"}},
                "cloud": {"account": {"uid": account}, "region": region},
                "finding_info": {"title": f"**{check}** title"}, "status_detail": "detail", "risk_details": "risk",
                "remediation": {"desc": "do it", "references": ["https://hub.prowler.com/check/x"]},
                "resources": [{"uid": "arn:aws:lambda:us-west-2:111122223333:function:arv-worker", "name": "arv-worker",
                               "region": region}]}

    def test_failed_checks_in_this_region_not_answered_here(self):
        prowler = [self.prowler("awslambda_function_url_public"), self.prowler("awslambda_function_no_dead_letter_queue"),
                   self.prowler("s3_bucket_public_access", status="PASS"), self.prowler("iam_root_mfa", region="us-east-1")]
        report = review.build(snapshot("admin"), prowler=prowler)
        security = report["security"]
        self.assertEqual((["awslambda_function_url_public"], 1), ([f["check"] for f in security["findings"]], security["covered"]))
        self.assertEqual("awslambda_function_url_public title", security["findings"][0]["title"])
        self.assertEqual("arv-orders", security["findings"][0]["workload"])
        self.assertIn("awslambda_function_url_public title", render.page(report))

    def test_output_from_another_account_is_refused(self):
        with self.assertRaises(ValueError):
            review.build(snapshot("admin"), prowler=[self.prowler("x", account="999999999999")])


class DeterminismTest(unittest.TestCase):
    def test_same_snapshot_same_bytes_whatever_the_call_order(self):
        data = snapshot("client_shaped")
        first = render.page(review.build(copy.deepcopy(data)))
        shuffled = copy.deepcopy(data)
        random.Random(7).shuffle(shuffled["calls"])
        self.assertEqual(first, render.page(review.build(shuffled)))

    def test_cli_writes_report_and_findings(self):
        with tempfile.TemporaryDirectory() as tmp:
            html, out = Path(tmp) / "r.html", Path(tmp) / "f.json"
            self.assertEqual(review.main([str(FIXTURE / "snapshots" / "admin.json"), "--html", str(html), "--json", str(out)]), 0)
            self.assertIn("Copy baseline", html.read_text(encoding="utf-8"))
            self.assertEqual(len(json.loads(out.read_text(encoding="utf-8"))["findings"]), 44)


class BaselineTest(unittest.TestCase):
    def entry(self, finding, expires):
        return {"id": finding["rule"], "root": "111122223333:us-west-2", "resource": finding["arn"],
                "owner": "team-a", "reason": "accept until: migrating, TICKET-1", "expires": expires}

    def test_tolerated_expired_and_retired(self):
        findings = review.build(snapshot("admin"))["findings"]
        orphan = next(f for f in findings if f["name"] == "arv-orphan")
        runtime = next(f for f in findings if f["rule"] == "LAMBDA_RUNTIME")
        gone = {**self.entry(orphan, "2027-01-01"), "resource": "arn:aws:lambda:us-west-2:111122223333:function:deleted"}
        report = review.build(snapshot("admin"), [self.entry(orphan, "2027-01-01"), self.entry(runtime, "2026-12-01"), gone])
        by_name = {(f["rule"], f["name"]): f for f in report["findings"]}
        self.assertTrue(by_name[("IDLE", "arv-orphan")]["baselined"])
        self.assertFalse(by_name[("LAMBDA_RUNTIME", "arv-old-runtime")]["baselined"])
        self.assertIn("expired on 2026-12-01", by_name[("LAMBDA_RUNTIME", "arv-old-runtime")]["expired"])
        self.assertEqual(len(report["retired"]), 1)

    def test_entry_without_owner_is_refused(self):
        finding = review.build(snapshot("admin"))["findings"][0]
        with self.assertRaises(ValueError):
            review.build(snapshot("admin"), [{**self.entry(finding, "2027-01-01"), "owner": ""}])


class RenderTest(unittest.TestCase):
    def test_names_are_escaped(self):
        data = snapshot("admin")
        for call in data["calls"]:
            for page in call["pages"]:
                for fn in page.get("Functions", []):
                    if fn["FunctionName"] == "arv-orphan":
                        fn["FunctionName"] = "<img src=x onerror=alert(1)>"
        page = render.page(review.build(data))
        self.assertNotIn("<img src=x", page)
        self.assertIn("&lt;img src=x", page)

    def test_resources_that_work_together_form_one_workload(self):
        report = review.build(snapshot("admin"))
        orders = next(g for g in report["workloads"] if any(r["name"] == "arv-orders-dlq" for r in g["resources"]))
        self.assertEqual({"arv-orders", "arv-orders-dlq", "arv-worker", "/aws/lambda/arv-worker"},
                         {r["name"] for r in orders["resources"]})
        self.assertIn("dead-letter", {kind for _, _, kind in orders["edges"]})
        self.assertEqual(review.STANDALONE, report["workloads"][-1]["name"])

    def test_fix_commands_name_the_resource_and_leave_the_topic_to_the_owner(self):
        findings = review.build(snapshot("admin"))["findings"]
        retention = next(f for f in findings if f["rule"] == "LOG_RETENTION")
        self.assertTrue(retention["fix_command"].startswith("aws logs put-retention-policy --region us-west-2 "
                                                            f"--log-group-name {retention['name']} "))
        alarm = next(f for f in findings if f["rule"] == "LAMBDA_NOT_OBSERVED")
        self.assertIn(f"Value={alarm['name']} ", alarm["fix_command"])
        self.assertIn(review.TOPIC, alarm["fix_command"])
        self.assertEqual("", next(f for f in findings if f["rule"] == "LAMBDA_ERRORS")["fix_command"])

    def test_failing_resources_carry_a_day_by_day_series(self):
        report = review.build(snapshot("admin"))
        failing = next(f for f in report["findings"] if f["rule"] == "LAMBDA_ERRORS")
        self.assertEqual({"Invocations (sum)", "Errors (sum)"}, set(failing["series"]))
        self.assertTrue(all(len(v) == report["window_days"] for v in failing["series"].values()))
        self.assertGreater(sum(failing["series"]["Errors (sum)"]), 0)
        self.assertEqual({}, next(f for f in report["findings"] if f["tier"] == 4)["series"])

    def test_every_action_and_tab_is_on_the_page(self):
        report = review.build(snapshot("admin"))
        page = render.page(report)
        for tab in ("start", "todo", "workloads", "findings", "blind", "decisions"):
            self.assertIn(f'id="{tab}" role="tabpanel"', page)
        for rule in {f["rule"] for f in report["findings"]}:
            self.assertIn(f'id="a-{render.anchor(rule)}"', page)
        self.assertEqual(len(report["findings"]), page.count('<details class="row fold"'))

    def test_every_link_in_the_page_has_a_target(self):
        page = render.page(review.build(snapshot("admin")))
        ids = set(re.findall(r' id="([^"]+)"', page))
        targets = set(re.findall(r'href="#([^"]+)"', page))
        self.assertIn(f'a-{render.anchor("IDLE")}', targets)
        self.assertEqual(set(), {html.unescape(t) for t in targets} - {html.unescape(i) for i in ids})

    def test_headline_names_the_latest_failure_and_counts_agree(self):
        report = review.build(snapshot("admin"))
        open_ = report["findings"]
        latest = max((f for f in open_ if f["tier"] == 1), key=lambda f: (f["last_seen"], f["name"]))
        head, last, _ = render.verdict(open_, report)
        self.assertIn(f'>{latest["name"]}', last)
        self.assertIn(render.short(latest["last_seen"], report["collected_at"]), last)
        self.assertEqual("5 resources failing, nobody alerted", head)
        idle = render.idle_counts(open_)[0]
        page = render.page(report)
        header = page.split("<header>", 1)[1].split("</header>", 1)[0]
        self.assertIn("<h1>AWS account review</h1>", header)
        self.assertIn("as role sandbox ·", header)
        self.assertNotIn(report["caller"], page)  # the page says it is private; it must not print who read it
        self.assertIn(f'<caption>{head}</caption>', header)
        self.assertIn(f'data-tier="5"><span class="sw" style="background:var(--t5)"></span>Idle</button></th>'
                      f'<td class="num">{idle}</td>', header)
        self.assertIn(f'<div class="ratio">{idle} of', page)
        self.assertIn(f"{idle} idle or empty:", page)
        self.assertIn(f'<div id="rows" data-page="{render.PAGE["findings"]}">', page)  # 26 findings: more than a page
        alone = [f for f in open_ if f["arn"] == latest["arn"]]
        head, last, _ = render.verdict(alone, report)
        self.assertEqual("1 resource failing, nobody alerted", head)
        self.assertTrue("days since" in last if len(latest["days"]) > 1 else "Most recent:" in last, last)
        self.assertEqual(("an IAM user", "the root user"), (render.caller_kind("arn:aws:iam::1:user/jo"),
                                                             render.caller_kind("arn:aws:iam::1:root")))
        self.assertEqual("15 Sep 2025", render.short("2025-09-15", "2026-12-04"))

    def test_summary_matches_the_page_and_stays_small(self):
        report = review.build(snapshot("admin"))
        text = render.summary(report)
        head = render.text(render.verdict([f for f in report["findings"] if not f.get("baselined")], report)[0])
        self.assertIn(head, text)
        self.assertIn(head, render.text(render.page(report)))
        self.assertNotIn("<", text.replace("<arn-of-a-topic", ""))
        self.assertLess(len(text), 8000)
        self.assertEqual(text, render.summary(review.build(snapshot("admin"))))
        failing = text.split("## Failing, nobody alerted")[1].split("## Do these first")[0]
        self.assertEqual(1, failing.count("- arv-failing:"))  # its errors; the missing alarm is what the section means

    def test_summary_lists_at_most_ten_failing_resources(self):
        report = review.build(snapshot("admin"))
        one = next(f for f in report["findings"] if f["tier"] == 1)
        report["findings"] += [{**one, "arn": f"{one['arn']}-{i}", "name": f"arv-copy-{i:02}"} for i in range(12)]
        text = render.summary(report)
        tier1 = len({f["arn"] for f in report["findings"] if f["tier"] == 1})
        self.assertIn(f"- {tier1 - 10} more resources: the report's All findings tab", text)
        self.assertNotIn("arv-copy-11", text)

    def test_irreversible_fixes_are_never_one_bulk_copy(self):
        report = review.build(snapshot("admin"))
        one = next(f for f in report["findings"] if f["rule"] == "LOG_RETENTION" and f["fix_command"] and not f["stack"])
        items = [one, {**one, "arn": one["arn"] + "-copy", "name": one["name"] + "-copy"}]
        html = render.action_section("LOG_RETENTION", items)
        self.assertNotIn("data-copy=", html)
        self.assertIn("Cannot be undone.", html)
        self.assertIn("Change (irreversible)", html)
        self.assertIn(f'data-copy="s-{render.anchor("LAMBDA_NOT_OBSERVED")}"', render.page(report))  # reversible fixes keep the bulk copy

    def test_unused_cost_is_grouped_by_kind(self):
        report = review.build(snapshot("admin"))
        priced = [f for f in report["findings"] if f.get("monthly")]
        html = render.unused_groups(priced)
        self.assertEqual(len({(f["rule"], f["type"]) for f in priced}), html.count('<details class="task fold" id="u-'))
        self.assertIn("Unattached EBS volumes", html)

    def test_each_workload_says_why_its_resources_belong_together(self):
        report = review.build(snapshot("admin"))
        orders = next(g for g in report["workloads"] if any(r["name"] == "arv-orders" for r in g["resources"]))
        self.assertEqual("Linked by failures, triggers", render.reason(orders))
        self.assertIn("arv-orders sends failed messages to arv-orders-dlq", render.connections(orders))
        self.assertEqual("DLQ_HAS_MESSAGES", orders["first"]["rule"])  # a failure leads its tier
        page = render.page(report)
        self.assertIn('paint-order="stroke">failures</text>', page)
        self.assertIn("held failed messages on 5 Dec.", page)

    def test_sparklines_survive_flat_single_and_empty_series(self):
        for values in ([0.0] * 90, [5.0], []):
            with self.subTest(values=values[:2]):
                self.assertIn("<svg", render.sparkline({"Invocations (sum)": values, "Errors (sum)": values}))

    def test_every_finding_has_a_command(self):
        for f in review.build(snapshot("admin"))["findings"]:
            self.assertTrue(f["repro"].startswith("aws "), f)


class FakeClient:
    def __init__(self, error=None, response=None):
        self.error, self.response = error, response

    def can_paginate(self, operation):
        return False

    def __getattr__(self, operation):
        def call(**params):
            if self.error:
                raise ClientError({"Error": {"Code": self.error, "Message": "no"}}, operation)
            return {**self.response, "ResponseMetadata": {"RequestId": "x"}}
        return call


class CollectTest(unittest.TestCase):
    def collector(self, client):
        c = collect.Collector(session=None, region="us-west-2", now=None)
        c.clients["lambda"] = client
        return c

    def test_denied_call_is_recorded_not_raised(self):
        record = self.collector(FakeClient(error="AccessDeniedException")).call("lambda", "get_policy", FunctionName="f")
        self.assertEqual((record["status"], record["code"], record["pages"]), ("denied", "AccessDeniedException", []))

    def test_missing_configuration_is_absent(self):
        record = self.collector(FakeClient(error="ResourceNotFoundException")).call("lambda", "get_policy", FunctionName="f")
        self.assertEqual(record["status"], "absent")

    def test_http_api_5xx_is_read_under_its_own_name_and_labelled_like_rest(self):
        c = self.collector(None)
        c.call = lambda service, operation, **params: self.__dict__.setdefault("queries", params["MetricDataQueries"])
        c.metrics((), (), (), (), (), "s", "e", apis=[("rest", "r1", "arv-rest"), ("http", "h1", "arv-http")])
        read = {q["Label"]: (q["MetricStat"]["Metric"]["MetricName"], q["MetricStat"]["Metric"]["Dimensions"][0])
                for q in self.queries}
        self.assertEqual(("5XXError", {"Name": "ApiName", "Value": "arv-rest"}), read["AWS/ApiGateway|5XXError|Sum|arv-rest"])
        self.assertEqual(("5xx", {"Name": "ApiId", "Value": "h1"}), read["AWS/ApiGateway|5XXError|Sum|arv-http"])

    def test_legacy_eu_buckets_are_in_eu_west_1(self):
        self.assertEqual(["us-east-1", "eu-west-1", "ap-south-1"],
                         [collect.bucket_region(c) for c in (None, "EU", "ap-south-1")])

    def test_role_credentials_renew_before_they_expire(self):
        renewals = []

        class Sts:
            def assume_role(self, **params):
                renewals.append(params["RoleArn"])
                # the first expires in a minute, inside botocore's refresh window; the next lasts an hour
                left = timedelta(minutes=1 if len(renewals) == 1 else 60)
                return {"Credentials": {"AccessKeyId": f"AK{len(renewals)}", "SecretAccessKey": "s", "SessionToken": "t",
                                        "Expiration": datetime.now(timezone.utc) + left}}

        session = SimpleNamespace(client=lambda service: Sts())
        creds = collect.assumed(session, "arn:aws:iam::111122223333:role/r").get_credentials()
        self.assertEqual("AK2", creds.get_frozen_credentials().access_key)
        self.assertEqual(2, len(renewals))

    def test_list_regions_makes_every_client_on_the_calling_thread(self):
        threads = set()

        class Client:
            def __getattr__(self, operation):
                return lambda **params: {"Buckets": [], "Regions": [{"RegionName": "us-east-1"}, {"RegionName": "eu-west-1"}]}

        def client(service, region_name=None):
            threads.add(threading.current_thread().name)
            return Client()

        session = SimpleNamespace(client=client, get_available_regions=lambda service: ["us-east-1", "eu-west-1"])
        with contextlib.redirect_stdout(io.StringIO()):
            collect.list_regions(session)
        self.assertEqual({threading.current_thread().name}, threads)

    def test_list_regions_survives_a_caller_that_may_not_list_buckets(self):
        class Client:
            def __getattr__(self, operation):
                if operation == "list_buckets":
                    def denied(**params):
                        raise ClientError({"Error": {"Code": "AccessDenied", "Message": "no"}}, operation)
                    return denied
                return lambda **params: {"Regions": [{"RegionName": "us-east-1"}]}

        session = SimpleNamespace(client=lambda service, region_name=None: Client(), get_available_regions=lambda s: [])
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(0, collect.list_regions(session))
        self.assertIn("s3: buckets not listed (AccessDenied)", out.getvalue())

    def test_response_metadata_is_dropped(self):
        record = self.collector(FakeClient(response={"Policy": "{}"})).call("lambda", "get_policy", FunctionName="f")
        self.assertEqual(record["pages"], [{"Policy": "{}"}])


if __name__ == "__main__":
    unittest.main()
