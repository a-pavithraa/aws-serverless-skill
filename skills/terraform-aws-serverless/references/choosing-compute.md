# Choosing compute, orchestration and the front door

Read this only when AWS's `aws-serverless` skill is not available. That skill asks the narrowing questions and keeps these thresholds current; this page is the minimum to decide without it. Decide each component separately, and give one recommendation with the reason the closest alternative does not fit.

## Compute

| Signal in the request | Use |
|---|---|
| An event source or trigger (SQS, Kinesis, S3, DynamoDB Streams, EventBridge, SNS, API Gateway), a non-Node.js HTTP handler, a container image, or no signal at all | Lambda Event Functions, On-Demand |
| A Node.js HTTP server listening on a port (Express, Hono, Fastify) | Lambda Web Functions: Node.js and zip only, no event source mappings, Provisioned Concurrency or SnapStart, 15 minutes per request |
| Untrusted or generated code, state kept across a session, OS access (FUSE, eBPF), custom ports, sessions up to 8 hours | Lambda MicroVMs |
| Traffic that never drains (peak under twice the mean in any 5–10 minute window), a GPU or instance type, Savings Plans, or an async or event-source invocation of 30–90 minutes | Event Functions on Lambda Managed Instances. Chosen when the function is created, so moving means a new function and a traffic shift |
| A synchronous invocation over 30 minutes, an async one over 90, or a long-running server | ECS on Fargate (`aws-ecs-fargate`) |

"Bursty", "high-volume" and "takes a while" are hints, not deciding facts: recommend provisionally and ask for the number (peak-to-mean ratio, longest single invocation, packaged size).

## Orchestration

- **One function** when the work is a straight sequence with no waits, retries per step or compensation.
- **Lambda durable functions** when the workflow should live in application code on Lambda and needs waits, approvals, callbacks, checkpointed retries or compensation. Runtimes: Python 3.13+, Node.js 22+, Java 17+, .NET 8+. An async durable execution can wait up to a year without paying for compute.
- **Step Functions** when the workflow is wanted as a state machine (visual, audited, shared across teams), needs Distributed Map, or starts and waits on ECS, Glue, Batch or SageMaker jobs (`.sync`), or the runtime is one durable functions does not support. Standard runs up to a year, Express up to 5 minutes.
- Retries, branching and approvals alone fit both: recommend durable functions provisionally and ask whether every step is the team's own code on Lambda.

## HTTP front door

- **HTTP API** by default: up to about 70% cheaper per request than REST API, with lower latency.
- **REST API** only for what HTTP API lacks: WAF, usage plans and API keys, request validation and transformation, caching, canary deployments, private or edge-optimized endpoints.
- **Function URL** for one function that needs HTTPS without API management. **WebSocket API** for persistent two-way connections.

> *Source: AWS's `aws-serverless` skill (AWS MCP server `retrieve_skill`) · read 2026-12-03*
