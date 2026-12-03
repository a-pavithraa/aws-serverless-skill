# Observability and sidecars on Fargate

## Decide whether you need a sidecar

Work down this list, and stop at the first step that answers the question you have:

1. **Alarms on what the load balancer and queues already publish** (see SKILL.md). No sidecar, no code change.
2. **Container Insights** (`setting { name = "containerInsights" }` on the cluster). Task CPU, memory and `RunningTaskCount`. No sidecar.
3. **Log metric filters** on the application's own log lines (for example, a count of `ERROR`). No sidecar.
4. **Custom metrics from code.** Use a metrics library that calls `PutMetricData` directly (for example, Micrometer's CloudWatch registry), with `cloudwatch:PutMetricData` on the task role. No sidecar.
5. **Traces, or "which downstream call is slow".** This step needs a sidecar: CloudWatch Application Signals, or an OpenTelemetry collector.
6. **Logs to a destination other than CloudWatch, or filtered before storage.** This step needs a FireLens (Fluent Bit) sidecar.

On a service with one task, a sidecar marked `essential = true` adds a new way to stop the application. Add one only for steps 5 and 6.

### What steps 3 and 4 cost

- Every custom metric series (each name and dimension combination) costs $0.30 a month for the first 10,000 in us-east-1, prorated by the hour. The publish interval does not change the price.
- A log metric filter has no charge of its own, but the metric it creates is a custom metric, billed for the hours in which it has data. A filter with no `default_value` and no dimension publishes a datapoint only when a line matches, so an `ERROR` filter costs cents a month in a quiet service. `default_value = 0` publishes every minute and makes it a full $0.30 series. A dimension multiplies that by every value seen.
- A metrics library that exports everything it records publishes hundreds of series: one per route, status, exception type and pool. Export an allow-list, and test the list, so a new tag does not multiply the bill. In one Spring Boot service a full export came to 200–250 series (about $60–75 a month), and an allow-list to about 50 (observed 2026-11-16).
- The same multiplication happens through an OpenTelemetry collector that writes to CloudWatch. Two defaults do it: percentile histograms (one series per bucket per route) and a `service.instance.id` that changes on every task start, which the exporter turns into a dimension. Drop both in the collector before export (a `filter` processor with the allow-list, and a `transform` or `resource` processor that deletes `service.instance.id`), or export no metrics at all and rely on the load balancer's metrics plus the `ERROR` filter below. A collector also takes CPU and memory from every task.
- The cheapest alert that still catches unknown failures is one metric filter on `ERROR` lines, with no dimensions and no `default_value`, and an alarm with `treat_missing_data = "notBreaching"`. It works only if every failure path logs at `ERROR`, including failed scheduled jobs and sweeps that stop early, not only HTTP requests, so pin those log levels with tests.
- On the task role, scope `cloudwatch:PutMetricData` with the `cloudwatch:namespace` condition key. It has no resource ARN (see `terraform-aws`, security-iam reference).

> *Sources: [Custom metrics pricing](https://aws.amazon.com/blogs/aws/aws-price-reduction-cloudwatch-custom-metrics/) · verified 2026-11-28; [Metric filter default value](https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/FilterAndPatternSyntaxForMetricFilters.html) · verified 2026-11-29*

### Which custom metrics are worth it

A metric is worth its cost when something reads it within minutes: an alarm, a deployment rollback, or a dashboard a person watches during an incident. Everything else is a report, and reports come from the database or the logs. Ask these in order, and stop at the first that answers:

1. **Does AWS already publish it?** Request count, 5xx, latency, queue depth, message age, Lambda errors and task CPU come from the load balancer, SQS, Lambda and ECS at no charge. A `@Timed` on the controller that fronts the load balancer duplicates `TargetResponseTime` at $0.30 a series.
2. **Is the row already in the database?** A count of orders placed or tickets created is one `SELECT` away. The query is exact and works for any past period. A counter is neither: it resets when the task restarts, loses the interval between the last push and a crash, and holds nothing from before the day it was added.
3. **Is it a failure?** Then it is an `ERROR` log line, and the one metric filter on `ERROR` already alarms on it. A counter per failure type is justified only when two failures need different alarm thresholds, for example a denied request (expected, alarm at a high rate) and an outage of a dependency (alarm on the first one). Those are two log lines with different levels or markers, not two counters.
4. **Would its absence be the only sign of a fault?** A job that runs every hour and silently stops, or an integration that returns 200 while writing nothing, shows up in no error path. That is the case for a counter: alarm on `Sum < 1` over the expected interval, with `treat_missing_data = "breaching"`. Keep the tag set closed: `job` and `result`, never an id, a user or a path from input.
5. **Is it a resource that fills up?** Connection pool pending, thread pool queue, heap. These are gauges that predict the next outage, and only the ones a person has acted on before earn a dashboard panel.

Two sizing rules once a metric passes:

- Each tag value is a series. Keep the cardinality of a metric under 10, and the number of tagged metrics to a handful. A tag whose values come from input (`uri` of a 404, a tenant, a contact id) grows without bound.
- Timers publish count, sum, average and max as separate series, and percentile histograms add one series per bucket. A `@Timed` on one route with `outcome` and `status` tags is about 20 series before any histogram.

The cost model depends on the export path. A metrics library or collector that calls `PutMetricData` (Micrometer's CloudWatch registry, the collector's `awsemf` exporter) creates classic custom metrics at $0.30 a series a month. A collector that sends OTLP to CloudWatch's OTel metrics endpoint pays $0.50 per GB ingested with no per-series charge; 50 series every 10 seconds is about 6 GB and $3 a month, so cardinality costs little there and volume (interval, histogram buckets) is what to watch. Either way, delete a metric that no alarm and no incident dashboard reads.

> *Sources: [Prometheus instrumentation practices](https://prometheus.io/docs/practices/instrumentation/) · verified 2026-11-29; [Micrometer tag values](https://docs.micrometer.io/micrometer/reference/concepts/naming.html) · verified 2026-11-29; [CloudWatch OTel metrics pricing](https://docs.aws.amazon.com/AmazonCloudWatch/latest/monitoring/metrics-otel-pricing.html) · verified 2026-11-29*

These steps assume CloudWatch stores the telemetry. For Grafana (LGTM or Grafana Cloud) or another OTLP backend, read [A backend other than CloudWatch](#a-backend-other-than-cloudwatch).

Two shortcuts that do not work as expected:

- **EMF printed to stdout.** AWS documents agent-free extraction of embedded metric format only for Lambda. For containers, the documented paths are the CloudWatch agent, or the CloudWatch OTLP endpoint (which AWS recommends). Test a metric in a real task before you depend on stdout EMF through `awslogs`.
- **A plain OpenTelemetry exporter pointed at AWS.** The CloudWatch OTLP endpoints (`https://xray.<region>.amazonaws.com/v1/traces`, `https://monitoring.<region>.amazonaws.com/v1/metrics`, `https://logs.<region>.amazonaws.com/v1/logs`) take HTTP only, not gRPC, and need SigV4-signed requests. Use a collector with the `sigv4auth` extension, or the ADOT agent.

> *Sources: [EMF with the CloudWatch agent](https://docs.aws.amazon.com/AmazonCloudWatch/latest/monitoring/CloudWatch_Embedded_Metric_Format_Generation_CloudWatch_Agent.html) · verified 2026-11-16; [CloudWatch OTLP endpoints](https://docs.aws.amazon.com/AmazonCloudWatch/latest/monitoring/CloudWatch-OTLPEndpoint.html) · verified 2026-11-16*

Do not add the X-Ray daemon as a sidecar, or the X-Ray SDK to new code. Both have been in maintenance mode since 2026-02-25. Use OpenTelemetry.

> *Source: [X-Ray SDK and daemon timeline](https://docs.aws.amazon.com/xray/latest/devguide/xray-sdk-daemon-timeline.html) · verified 2026-11-16*

## The `awslogs` driver loses logs by default

Since 2025-06-25, a container without `mode` in its `logConfiguration` uses `non-blocking` mode, with a `max-buffer-size` of `10m`. When the buffer is full, new log lines are lost. `blocking` mode keeps every line, but a write to stdout then waits when CloudWatch Logs is slow, and the application can hang and fail its health check.

Choose a mode on purpose, and write it in the task definition:

```hcl
logConfiguration = {
  logDriver = "awslogs"
  options = {
    "awslogs-group"         = aws_cloudwatch_log_group.app.name
    "awslogs-region"        = var.aws_region
    "awslogs-stream-prefix" = "app"
    "mode"                  = "non-blocking"
    "max-buffer-size"       = "25m" # size it from the log rate in a burst
  }
}
```

Put records that must not be lost (an audit trail, for example) in a database, not only in logs.

> *Source: [ECS task definition parameters, logConfiguration](https://docs.aws.amazon.com/AmazonECS/latest/developerguide/task_definition_parameters.html) · verified 2026-11-16*

## Adding a sidecar

### Application Signals (traces and service metrics for Java, Python, .NET, Node.js)

Fargate supports only the sidecar layout. The daemon layout does not run on Fargate. The task uses `awsvpc`.

| Container | `essential` | Role |
| --- | --- | --- |
| `init` (the ADOT auto-instrumentation image) | `false` | Copies the agent into a shared volume, then exits |
| `ecs-cwagent` (CloudWatch agent) | `false` | Receives telemetry and sends it to CloudWatch |
| the application | `true` | `dependsOn = [{ containerName = "init", condition = "SUCCESS" }]`, mounts the shared volume, loads the agent with `JAVA_TOOL_OPTIONS` (or the language's equivalent) |

- `COMPLETE` and `SUCCESS` cannot be set on an essential container. If you mark `init` essential, the task definition is rejected, or the task stops when `init` exits.
- The agent's configuration goes in an SSM parameter, injected through `secrets` as `CW_CONFIG_CONTENT`. Fargate has no host file to mount.
- The **task role** needs `CloudWatchAgentServerPolicy`, plus whatever the application already needs.
- Application Signals needs a one-time enablement in each account. The first enablement creates `AWSServiceRoleForCloudWatchApplicationSignals`. Where a platform team owns the account, ask them for it.
- The Java agent must be version 1.32.2 or later. Check that the agent release supports the application's Java version.

> *Sources: [Application Signals on ECS](https://docs.aws.amazon.com/AmazonCloudWatch/latest/monitoring/CloudWatch-Application-Signals-Enable-ECSMain.html) · verified 2026-11-16; [ECS sidecar layout](https://docs.aws.amazon.com/AmazonCloudWatch/latest/monitoring/CloudWatch-Application-Signals-ECS-Sidecar.html) · verified 2026-11-16*

### Rules for any sidecar

- **Start and stop order.** Shutdown reverses `dependsOn`. Make the application depend on the collector (`condition = "START"`), so the collector starts first and stops last, after the application flushes its telemetry. `HEALTHY` needs a container health check, and most collector images have no shell for a `CMD-SHELL` check.
- **Memory.** Without a container-level `memory`, a JVM sizes its heap from the whole task's memory, and the sidecar's use then pushes the task into an out-of-memory stop. Give the application container `memory = task_memory - sidecar_memory`, and give the sidecar its own `memory`.
- **Its own logs.** Give the sidecar a `logConfiguration` with its own stream prefix. A non-essential collector that crashes stops sending telemetry without stopping the task, so alarm on missing data, not only on bad values.
- **Network.** The sidecar needs outbound 443 to the CloudWatch, X-Ray and Logs endpoints, through the same NAT or VPC endpoints as the application.
- **Image.** Pull from `public.ecr.aws` or a private ECR copy, pinned to a version, not `latest`.
- **One instrumentation.** A tracing library in the code and an auto-instrumentation agent both create spans for the same calls. Use one of them.

> *Source: [ContainerDependency](https://docs.aws.amazon.com/AmazonECS/latest/APIReference/API_ContainerDependency.html) · verified 2026-11-16*

### FireLens

- Use it only to send logs somewhere other than CloudWatch, to several places, or to filter or redact before storage.
- When a plugin's `Mem_Buf_Limit` is exceeded, Fluent Bit pauses the input and new records are lost. For production volume, use filesystem buffering.
- Do not allow inbound traffic on port 24224 in the task's security group.

> *Source: [FireLens buffer limits](https://docs.aws.amazon.com/AmazonECS/latest/developerguide/firelens-docker-buffer-limit.html) · verified 2026-11-16*

## A backend other than CloudWatch

For Grafana (Loki, Tempo and Mimir, or Grafana Cloud) or another OTLP vendor:

- **Dashboards only.** If people want Grafana dashboards but no new store, keep CloudWatch as the store and add Grafana with the CloudWatch data source. No sidecar, and no second copy of regulated data.
- **Where the collector runs.** Fargate does not support the `DAEMON` scheduling strategy. Run the collector (Grafana Alloy or an OpenTelemetry Collector) as a sidecar in each task, or as a gateway service that the tasks send to. A gateway is worth it once many services report, or for tail sampling, which needs every span of a trace at the same collector.
- **Direct export works, but use a collector for regulated data.** These backends take OTLP over HTTP with a token in a header, not SigV4, so the application can export without a collector. A collector keeps the redaction rules and the backend token in one container instead of in each application, and it buffers through a backend outage.
- **Keep the rollback alarm in CloudWatch.** The service's `alarms` block reads only CloudWatch alarms, and works only with the rolling update (`ECS`) deployment controller. A Grafana alert cannot stop or roll back a deployment.
- **Keep `awslogs` on the application container, with short retention.** A missing secret key, a failed migration or a JVM out-of-memory stop happens before the agent and the collector run, and a crashed non-essential collector drops telemetry without stopping the task. Send the full logs over OTLP through the same collector, instead of adding a FireLens sidecar. Loki takes OTLP logs at `/otlp`. Before Loki 3.0 it rejects them unless `allow_structured_metadata` is `true`.
- **Regulated data leaving AWS.** A SaaS backend needs the vendor's BAA (or what your compliance program requires), and outbound access through the network owner's NAT. A self-hosted backend's object storage holds the same data as the database and needs the same controls.

> *Sources: [ECS service parameters, `schedulingStrategy`](https://docs.aws.amazon.com/AmazonECS/latest/developerguide/service_definition_parameters.html) · verified 2026-11-16; [Alarm-based rollback](https://docs.aws.amazon.com/AmazonECS/latest/developerguide/deployment-alarm-failure.html) · verified 2026-11-16; [Loki OTLP ingestion](https://grafana.com/docs/loki/latest/send-data/otel/) · verified 2026-11-16; [Grafana Cloud OTLP endpoint](https://grafana.com/docs/grafana-cloud/send-data/otlp/send-data-otlp/) · verified 2026-11-16*

## Telemetry and regulated data

Traces and their attributes are a second copy of what the application handles, with their own retention and their own readers. Before you turn tracing on for an application that handles PHI or other regulated data:

- Check that the tracing service is on the compliance program's eligible-services list.
- Drop or redact URL query strings, exception messages and request bodies in the agent or collector configuration. "Keep personal data out of exception messages" is not a rule the application can keep: a database constraint error quotes the row's values, an AWS `ValidationException` repeats the input, and an HTTP client error carries the response body. Every handler that logs the exception exports those. In the collector, a `transform` processor that deletes `exception.message` from span events and log records, and keeps `exception.type` and the stack frames, removes all of them in one place. Prove it with a test that exports a library exception carrying a fake email and checks the stored record.
- Put the trace id in the body of every 5xx response. A user or support person quotes it, and it leads straight to the logs, without anyone searching by time and guessing.
- Keep the agent's SQL statement sanitizer on. Do not capture bind parameters.
- Set retention on the trace and span log groups.
- Give access to trace data only to people who may read the underlying records.
- Log an AWS SDK failure by its exception class, HTTP status and AWS error code (for example `ThrottlingException 400 Throttling`), not by its message. The code tells throttling from `AccessDenied` from a KMS error, which is what an operator acts on. The message can echo request values.
- A CloudWatch Logs data protection policy in audit mode counts log events with findings in the `LogEventsWithFindings` metric (`AWS/Logs`). Before you alarm on it, list the metric's real dimensions with `aws cloudwatch list-metrics --namespace AWS/Logs --metric-name LogEventsWithFindings`. An alarm on a dimension the metric does not have never fires.

> *Source: [Data protection policies](https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/cloudwatch-logs-data-protection-policies.html) · verified 2026-11-28*
