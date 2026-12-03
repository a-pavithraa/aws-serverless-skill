---
name: terraform-aws-serverless
description: "Use when writing or reviewing Terraform for Lambda, API Gateway, SQS, SNS, EventBridge or Step Functions, or debugging them once deployed: Lambda Layers, shared dependencies and package size, log levels, tracing, Powertools, alarms, SQS visibility timeouts and DLQs, concurrency quotas, payload limits, API Gateway going-live settings. Choosing the form factor, orchestration or API type belongs to AWS's aws-serverless skill when installed. Not for a new service from a template (creating-aws-projects)."
---

# Serverless resources in Terraform

This skill covers the Terraform for serverless resources, and the traps that show up after they deploy. It does not choose the compute. When the form factor, the capacity provider or the orchestration service is still open, use AWS's `aws-serverless` skill (from the AWS MCP server or the AWS skills repository) to decide, then come back here for the Terraform. When that skill is not available, decide with `references/choosing-compute.md`.

## Quick Reference

| Topic | Reference File | Key Insight |
|-------|---------------|-------------|
| Choosing compute (fallback) | `references/choosing-compute.md` | Only without AWS's `aws-serverless` skill; one recommendation per component |
| Lambda internals | `references/lambda-patterns.md` | Cold start happens per concurrent execution; SnapStart and concurrency in HCL |
| Lambda Layers | `references/lambda-patterns.md` | Binaries, custom runtimes and Powertools; NOT a package manager |
| Observability | `references/lambda-powertools.md` | Structured JSON logs; choose tracing deliberately (X-Ray SDK is in maintenance) |
| Monitoring/alarms | `references/monitoring.md` | Alert on symptoms (errors, latency), not causes (CPU); pair `notBreaching` with a liveness alarm |
| Event-driven | `references/event-driven.md` | Transform, not transport; storage-first; SQS and DynamoDB Streams settings |
| API Gateway | `references/api-gateway.md` | Going-live checklist: logging, throttling, WAF, X-Ray |

## Critical Anti-Patterns

### Lambda
- **Don't** use Lambda Layers as a package manager. When asked whether shared libraries belong in a layer, answer with three points:
  1. **Layers are for** binary dependencies (FFmpeg, ImageMagick), custom runtimes (LLRT, Bun) and AWS-provided layers (Powertools). Ordinary pip or npm libraries such as `requests` or `pydantic` are not layer candidates. Each function bundles what it imports, from a lockfile.
  2. **A layer has costs.** It adds a mount and initialization step to every cold start, and INIT is billed since August 2025. It also breaks local development, hides the libraries from vulnerability scanners that read the function package, has no semantic versioning, and counts toward the limit of 5 layers per function.
  3. **Shared code is not a size problem.** If a package is too large, bundle and tree-shake it, or use a container image. Don't move libraries into a layer to make it smaller.
- **Don't** call Lambda synchronously from Lambda — use SQS, SNS, or Step Functions
- **Don't** set user-facing API timeout to 30s ; use async for long operations
- **Don't** assume a long function timeout raises the caller's. API Gateway still cuts off at 29 seconds, SDK clients have their own socket timeouts, and a NAT gateway drops a connection idle for 350 seconds, so a long call needs TCP keep-alives

### Observability
- **Don't** log unstructured text: set `logging_config { log_format = "JSON" }` and use the language's logger, or Powertools Logger. Set the log level in one place, not in both
- **Don't** set `system_log_level = "WARN"` on a function whose `REPORT` lines you query. Lambda assigns the successful `report` and `start` events to INFO, so at WARN the log group has no duration, memory or init figures, and a Logs Insights cold-start query returns nothing. Keep WARN for functions where CloudWatch metrics are enough
- **Don't** add the X-Ray SDK or Powertools Tracer to new functions by default: it is in maintenance mode. Use active tracing, or a tested OpenTelemetry layer
- **Don't** call CloudWatch API synchronously for metrics — use Powertools Metrics (EMF format)
- **Don't** alert on resource utilization (CPU, memory) — alert on user-impacting symptoms

> *Source: [Lambda log-level filtering](https://docs.aws.amazon.com/lambda/latest/dg/monitoring-cloudwatchlogs-log-level.html) · verified 2026-11-29*

### Event-Driven
- **Don't** set SQS visibility timeout shorter than Lambda timeout — set it to 6× Lambda timeout plus the batching window (3 hours at the 30-minute maximum, under SQS's 12-hour ceiling). Lambda refuses to create the event source mapping when the function timeout exceeds the visibility timeout, but does not re-check when the function timeout is raised later
- **Don't** set `maxReceiveCount` below 5 on a queue Lambda consumes. AWS recommends at least 5, so a throttled batch gets retries before the DLQ
- **Don't** omit a DLQ — always pair queues with a DLQ and alarm on it
- **Don't** use Lambda to transport data between services — use direct integrations; reserve Lambda for transforming data

> "Use Lambda to transform data, not to transport data between services." — Jérôme Van Der Linden

## Cost questions

For prices, use the AWS Pricing MCP server (`awslabs.aws-pricing-mcp-server`). Its [README](https://github.com/awslabs/mcp/tree/main/src/aws-pricing-mcp-server) has the setup. Prices in this skill are dated examples, not quotes.

---

## Reference Loading Strategy

Load references based on what the user is asking:

1. **Cold starts, SnapStart, memory tuning, concurrency, Layers** → `references/lambda-patterns.md`
2. **Logging, tracing, metrics, Powertools setup** → `references/lambda-powertools.md`
3. **CloudWatch alarms, dashboards, alerting strategy** → `references/monitoring.md`
4. **SQS, SNS, EventBridge, DynamoDB Streams, Step Functions integrations** → `references/event-driven.md`
5. **API Gateway (going-live checklist, WAF, X-Ray, security)** → `references/api-gateway.md`
6. **Form factor, durable functions or Step Functions, HTTP or REST API, when AWS's `aws-serverless` skill is not available** → `references/choosing-compute.md`
