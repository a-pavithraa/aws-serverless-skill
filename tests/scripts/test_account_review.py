"""aws-account-review tests. Offline: they read the redacted sandbox snapshots in
tests/fixtures/account-review/snapshots, collected from the planted fixture (sandbox/main.tf)."""

import copy
import json
import random
import sys
import tempfile
import unittest
from pathlib import Path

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
        self.assertIn("last 2026-10-01 (64 day(s) before the snapshot)", failing["LAMBDA_ERRORS"]["detail"])
        page = render.page(report)
        self.assertIn("failed earlier in that window (most recently 2026-10-01) and still have no alarm", page)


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


class LoadBalancerTest(unittest.TestCase):
    def test_empty_is_waste_and_unhealthy_targets_are_an_incident(self):
        empty = {f["rule"]: f for f in review.build(snapshot("admin"))["findings"] if f["name"] == "arv-lb-empty"}
        self.assertEqual((5, 16.43), (empty["ELB_NO_TARGETS"]["tier"], empty["ELB_NO_TARGETS"]["monthly"]))
        data = snapshot("admin")
        for call in data["calls"]:
            if call["operation"] == "describe_target_health":
                call["pages"] = [{"TargetHealthDescriptions": [{"Target": {"Id": "i-0abc", "Port": 80},
                                                                "TargetHealth": {"State": "unhealthy"}}]}]
        [failing] = [f for f in review.build(data)["findings"] if f["name"] == "arv-lb-empty"]
        self.assertEqual(("ELB_NO_HEALTHY_TARGET", 1), (failing["rule"], failing["tier"]))
        self.assertIn("1 target(s), none healthy (unhealthy)", failing["detail"])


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
        self.assertEqual("2026-12-04", worker["last_seen"])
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
        retention = next(f for f in report["findings"] if f["rule"] == "LOG_RETENTION")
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
            self.assertEqual(len(json.loads(out.read_text(encoding="utf-8"))["findings"]), 26)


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

    def test_headline_names_the_latest_failure_and_counts_agree(self):
        report = review.build(snapshot("admin"))
        open_ = report["findings"]
        latest = max((f for f in open_ if f["tier"] == 1), key=lambda f: (f["last_seen"], f["name"]))
        head, sub = render.verdict(open_, report)
        self.assertIn(f'>{latest["name"]}', head)
        self.assertIn(latest["last_seen"], head)
        idle = render.idle_counts(open_)[0]
        page = render.page(report)
        self.assertIn(f"{idle} look idle or empty", sub)
        self.assertIn(f'<div class="ratio">{idle} of', page)
        self.assertIn(f"{idle} idle or empty:", page)
        self.assertIn(f'<div id="rows" data-page="{render.PAGE["findings"]}">', page)  # 26 findings: more than a page
        alone = [f for f in open_ if f["arn"] == latest["arn"]]
        head = render.verdict(alone, report)[0]
        self.assertIn("Nobody is alerted when it fails.", head)
        self.assertTrue("days since" in head if len(latest["days"]) > 1 else latest["last_seen"] in head, head)
        self.assertEqual("the day before this review", render.ago("2026-12-03", "2026-12-04"))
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

    def test_irreversible_fixes_are_never_one_bulk_copy(self):
        report = review.build(snapshot("admin"))
        one = next(f for f in report["findings"] if f["rule"] == "LOG_RETENTION" and f["fix_command"] and not f["stack"])
        items = [one, {**one, "arn": one["arn"] + "-copy", "name": one["name"] + "-copy"}]
        html = render.action_section("LOG_RETENTION", items)
        self.assertNotIn("data-copy=", html)
        self.assertIn("Cannot be undone.", html)
        self.assertIn("Change (irreversible)", html)
        self.assertIn('data-copy="s-lambda-not-observed"', render.page(report))  # reversible fixes keep the bulk copy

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
        self.assertIn("Last failure seen 2026-12-04", page)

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

    def test_response_metadata_is_dropped(self):
        record = self.collector(FakeClient(response={"Policy": "{}"})).call("lambda", "get_policy", FunctionName="f")
        self.assertEqual(record["pages"], [{"Policy": "{}"}])


if __name__ == "__main__":
    unittest.main()
