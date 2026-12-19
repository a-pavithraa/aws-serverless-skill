# AWS Engineering Skills

Use Claude Code and Codex to create AWS projects from tested Terraform templates, enforce infrastructure standards in CI, and find operational failures in live AWS accounts.

[Try the offline demo](#try-it-without-an-aws-account) · [Ask the agent](#serve-the-report-and-ask-the-agent) · [See the account review](#account-review-screenshots) · [See the Terraform harness](#aws-iac-team-harness) · [Browse all skills](#skills)

## Install

```bash
git clone https://github.com/a-pavithraa/aws-engineering-skills.git
cd aws-engineering-skills
python3 install.py            # Claude Code
python3 install.py --codex    # Codex
```

The script needs Python 3.10 or later. You can run it again safely. For Claude Code, it adds this marketplace, installs the plugin at user scope and turns on auto-update. For Codex, it copies the skill folders into `~/.codex/skills` and replaces only the folders that it copied before.

To install manually in Claude Code, run these commands. The marketplace keeps its original name, `aws-serverless-skill`, so existing installations can continue to receive updates.

```
/plugin marketplace add a-pavithraa/aws-engineering-skills
/plugin install aws-infrastructure-skills@aws-serverless-skill
```

## What to ask Claude Code or Codex

| Where to start | Prompt |
| --- | --- |
| [Terraform project](#aws-iac-team-harness) | Review my AWS Terraform code without changing anything. What should I fix first? |
| [Live AWS account](#aws-account-review) | Review my AWS account without making changes. Show me what’s failing and open the report. |
| [New project](#creating-aws-projects) | Create a small HTTP API and stop before deploying. |

## Try it without an AWS account

A one-minute tour of the report on a synthetic account. The agent's reply in it is scripted.

https://github.com/user-attachments/assets/132ad836-f497-4c7d-8290-468df81a21af

Try this from the repository root.

> Open the offline AWS account review demo so I can ask questions in the report.

Open the private link the agent gives you. [Ask about a finding](#serve-the-report-and-ask-the-agent) or [preview the screenshots](#account-review-screenshots).

<details>
<summary>Run the demo manually and compare two permission levels</summary>

These commands render the same sandbox as an administrator and as a role with restricted access.

```bash
python3 skills/aws-account-review/scripts/review.py tests/fixtures/account-review/snapshots/admin.json \
    --html /tmp/admin.html --summary /tmp/admin.md --notes tests/fixtures/account-review/notes/admin.json
python3 skills/aws-account-review/scripts/review.py tests/fixtures/account-review/snapshots/client_shaped.json \
    --html /tmp/restricted.html --summary /tmp/restricted.md --notes tests/fixtures/account-review/notes/client_shaped.json
```

The administrator sees 5 resources failing with nobody alerted; the restricted role sees 4, because API Gateway is denied and `arv-http-api` cannot be read. The restricted summary says so under **Not read** and names the read-only permission that would close the gap. Less access never reads as better news. Each **Start here** card is a decision the agent drafted from the evidence file, with what each result of its check leads to.

</details>

## Serve the report and ask the agent

Opening the HTML file directly lets you explore the report. The [offline demo prompt](#try-it-without-an-aws-account) also starts a local server so you can ask questions in the **Agent** panel.

Open the full URL the agent prints. In **Start here**, open the third conclusion, on the EventBridge rule, and click **Ask why** at the end of its evidence row. Enter “Do the 39 failed deliveries prove that the Lambda permission is missing?”, then choose **Add to message** and **Send to agent**. The agent receives the selected claim with your question. You can also open a finding under **All findings** and choose **Explain** or **Suggest a fix**.

![Synthetic report with an Agent reply explaining why failed deliveries alone cannot prove a permission issue](docs/screenshots/account-review/08-agent.png)

### Start the server yourself

After [rendering the offline demo](#try-it-without-an-aws-account), run this from the repository root. Substitute your report path if you saved it elsewhere.

```bash
python3 skills/aws-account-review/scripts/serve.py start /tmp/restricted.html
```

Keep that terminal open. The server listens on `127.0.0.1` and prints a private URL containing an access token. Keep the URL and the conversation file beside the report private. Stop the server with **Ctrl+C**.

**Save decisions** in the served report writes the owner, date and reason you picked to `baseline.json` beside the report. The next review that writes to that folder loads it: accepted risks leave the list until their date, and planned fixes stay, marked Planned.

**If the panel says “not listening”**, ask your coding agent to poll the same report path. The server queues messages until the agent reads them. It does not start a model.

<details>
<summary>How the agent reads and replies to a message</summary>

Run these in a separate terminal. The first command waits for a message and returns its text, selected items and sequence number. Replace `1` with the returned `seq` and put the plain-text response in `answer.md`.

```bash
python3 skills/aws-account-review/scripts/serve.py poll /tmp/restricted.html --timeout 120
python3 skills/aws-account-review/scripts/serve.py reply /tmp/restricted.html --to 1 --file answer.md
```

Reply to each message, then poll again. In Codex, run the timed poll in the foreground so the agent sees the result. If it times out, start another poll to keep listening.

</details>

## Account review screenshots

These seven views use the bundled synthetic sandbox with restricted permissions. [Skip to the skills](#skills).

### Account overview

A status line under the title counts what is failing with nobody alerted; each count opens those findings. A banner says what this role could not read. Below it, the agent's three conclusions fold to one line each; the third, opened here, walks through an EventBridge rule that failed to deliver all 39 events.

![Status line with failure counts, a partial-view banner, and a read-only check for the failing EventBridge rule](docs/screenshots/account-review/01-start.png)

### Workload map

Follow the failing rule to its Lambda target and see which other resources share that function.

![Workload diagram highlighting the failed EventBridge delivery and its connections to Lambda and queues](docs/screenshots/account-review/02-workloads.png)

### Monitoring coverage

Check whether each live resource keeps logs, has an alarm for the relevant failure, and routes that alarm to a responder.

![Monitoring summary and function-level table showing gaps in logging, alarms and alert delivery](docs/screenshots/account-review/03-monitoring.png)

### Potential savings

The demo estimates about $49 per month for potentially unused resources. Review the evidence with each owner before making changes. The demo excludes actual billing data.

![Estimated monthly costs for empty and idle load balancers, provisioned concurrency and unused Elastic IPs](docs/screenshots/account-review/06-cost.png)

<details>
<summary>To do: one task per kind of problem, and how to prevent the next one</summary>

![Alarm task with a read-only check, the owner's change, and a Prevent step naming the Terraform harness check and Well-Architected practice](docs/screenshots/account-review/04-todo.png)

</details>

<details>
<summary>Finding details and owner decisions</summary>

![Findings by harm above the list, a link to the To do view, and an expanded alarm finding with fields for an owner, decision and date](docs/screenshots/account-review/05-findings.png)

</details>

<details>
<summary>Access gaps and the permissions needed to close them</summary>

![Denied AWS calls alongside the checks they block and the permissions needed to run them](docs/screenshots/account-review/07-blind.png)

</details>

## Skills

### `creating-aws-projects`

Creates a new AWS application from a tested Copier template. Each template has a small working application, Terraform, scoped IAM, logs with retention, alarms, a dashboard, a runbook, mocked Terraform tests and the probes that the deployment verifier sends.

| Pattern | Status |
| --- | --- |
| `apigw-lambda` (HTTP API, Lambda Python 3.13 on arm64) | Template exists. Verified in a sandbox account (`docs/evidence/task-6-sandbox`). The profile stays `candidate` until a person reviews the evidence. |
| `sqs-lambda-worker` (SQS queue, dead-letter queue, Lambda Python 3.13 on arm64, Powertools batch and idempotency) | Template exists. Verified in a sandbox account (`docs/evidence/task-8-sqs-sandbox`). The profile stays `candidate` until a person reviews the evidence. |
| `ecs-web` (ECS Express Mode, Fargate arm64, Python 3.13 container) | Template exists. Sandbox evidence: `docs/evidence/task-8-ecs-sandbox`. The profile stays `candidate` until a person reviews the evidence. Two tasks by default, the `instance` field and the multi-instance probe came later: they are unit-tested only, not yet verified in a sandbox account. |
| `apigw-step-functions` (REST API, synchronous Express workflow) | Template exists. Sandbox evidence: `docs/evidence/task-9-sfn-sandbox`. The profile stays `candidate` until a person reviews the evidence. |
| `network` (VPC from `terraform-aws-modules/vpc`, own state, subnet IDs in SSM) | Template exists. Sandbox evidence: `docs/evidence/task-9-network-sandbox`. The profile stays `candidate` until a person reviews the evidence. |
| `alb-ec2` (Application Load Balancer, Auto Scaling group, AL2023 arm64, Python 3.13) | Template exists. Sandbox evidence: `docs/evidence/task-9-ec2-sandbox`. The profile stays `candidate` until a person reviews the evidence. The `instance` field and the multi-instance probe came later: they are unit-tested only, not yet verified in a sandbox account. |

The skill renders only runtime profiles that pass the gate in `scripts/profiles.py`. `scripts/render.py` refuses an existing directory, except `ecs-web` with `--infra-only`, which adds `infra/`, the runbook and the probe to an existing containerised app and refuses to overwrite any of them. Unit-tested only; no sandbox run yet. `scripts/check_new_project.py` checks the result.

### `aws-iac-team-harness`

The harness gives developers and coding agents the same Terraform checks to run locally and in CI. In this example, a one-line change leaves the SNS topic encrypted but prevents CloudWatch from using the key. Terraform validation and all nine mocked Terraform tests pass. The harness catches the problem before deployment.

![Seven checks before and after restoring the alarm topic key. Only Checkov fails before the fix.](docs/examples/team-harness/comparison.png)

[Run the example](docs/examples/team-harness/README.md) · [Inspect the failure](docs/examples/team-harness/before.json) · [Check the fix](docs/examples/team-harness/after.json) · [See a plan that replaces an orders table](docs/examples/team-harness/plan.md)

For a [read-only review](#what-to-ask-claude-code-or-codex), the agent checks a temporary copy and reports the affected environment, the smallest fix and any checks it could not run.

To install the checks in your repository, use `scripts/apply_harness.py`. A rerun updates only files nobody edited.

| Script | What it does |
| --- | --- |
| `check.py` | Runs `fmt`, `init`, `validate`, `tflint`, `checkov` (once for each `envs/*.tfvars`) and `terraform-test` on each Terraform root. Reports PASS, FAIL or UNVERIFIED for each check. A missing tool is never a pass. |
| `baseline.py` | Records the findings that a repository already has, each with an owner, a reason and an expiry date. New findings still fail. |
| `plan_summary.py` | Summarizes `terraform show -json` without attribute values, and flags stateful resources that are destroyed or replaced. |
| `plan_provenance.py` | Binds a saved plan to its commit, account, region, root, backend and Terraform version. The apply job refuses the plan if any of them changed. |
| `verify_deployment.py` | Checks a deployment: target, deployed code hash, signed and unsigned probes, logs by request ID, then traces, alarms and alerting. A repeated probe shows that two or more instances answered and agree. `watch-rollout` probes while a rollout runs and lists the instances and source hashes that answered. Both are unit-tested only, not yet verified in a sandbox account. |

Custom Checkov checks exist only where no upstream check covers the requirement: a Lambda function without a managed log group or an alarm, an alarm topic on the AWS managed key, an alarm topic without a subscription (flagged per environment in the deploy plan, without blocking it), a dead-letter queue without an alarm, an ECS service without an alarm. `references/coverage.md` lists each one with the test that proves it.

### `aws-account-review`

Reviews a live account read-only, with whatever access the caller has: Lambda, ECS, SQS, load balancers, log groups, S3, EC2 leftovers (stopped instances, unattached volumes, unused Elastic IPs), and what is billed by the hour while barely used (NAT gateways and interface endpoints with no traffic, API caches nothing hits, unused table capacity and stream shards, a second trail copying management events, alarms on deleted resources). `scripts/collect.py` records every API response once (a denied call is recorded, not skipped); `scripts/review.py` ranks findings by harm from that snapshot, offline, and writes one HTML report and a short Markdown summary. No model is needed to produce either: run the two scripts. Tier 1 is live, failing in the last 7 days, and nobody is alerted; tier 5 is idle. The report also shows cost (Cost Explorer with `--cost`, Cost Optimization Hub, what unused resources cost a month) and, given Prowler output, security. Each finding names its owner (tag, stack, AWS-created or CloudTrail creator) and the CLI command that reproduces it, and the report exports decisions as a `baseline.json` in the harness format. Proved on a planted sandbox fixture with exact recall and precision, including as a role denied what a real client user is denied (`tests/fixtures/account-review`). See `docs/decisions/account-review.md`.

The [AI decision support proposal](docs/design/account-review-ai-decisions.md) shows how the agent turns findings into choices for the owner: each decision in the brief can say what each result of its check leads to and how the owner will know the action worked.

### `terraform-aws`

Guidance for Terraform on AWS: module layout, state, IAM, KMS, secrets and CI pipelines.

### `terraform-aws-serverless`

Guidance for Lambda, API Gateway, SQS, SNS, EventBridge and Step Functions in Terraform: layers and packaging, log levels, Powertools and tracing, alarms, SQS visibility timeouts and DLQs, concurrency quotas and payload limits. Choosing the compute or orchestration (Web Functions, Managed Instances, MicroVMs, Durable Functions or Step Functions) is left to AWS's own `aws-serverless` skill, from the AWS MCP server or AWS's skills repository; install it alongside this one. Without it, the skill falls back to a short decision page that is updated less often. Renamed from `aws-serverless` to avoid sharing that skill's name.

### `aws-dynamodb`

Guidance for DynamoDB data modeling: access patterns, keys, indexes, hot partitions, capacity mode and cost.

### `aws-ecs-fargate`

Guidance for an ECS Fargate service in Terraform when a platform team owns the VPC, load balancer, roles and secrets: checking platform inputs at plan time, secrets injected by JSON key (and why a rotated secret needs a new deployment), image digests and an ECR lifecycle that cannot delete a running image, circuit breaker and alarm rollback, alarms on a shared load balancer, stopped-task diagnosis, and what to fix before running more than one task. It ends with a review checklist. A reference covers observability: when a sidecar (CloudWatch agent, OpenTelemetry collector, FireLens) is worth it, how to wire one, and what changes with a Grafana or other OTLP backend.

### `aws-connect`

Guidance for Amazon Connect in Terraform: who owns each resource (Terraform or the console), flows authored as a graph and checked at plan time, Lambda functions in flows (instance association, the 8-second limit, status-only replies), PHI in flow logs and contact attributes, security profiles with access-control tags, provider gaps and their `awscc` alternatives, and contact events to SQS. It ends with a review checklist.

## Test

```bash
uv run --no-project --with copier==9.19.1 --with pyyaml --with boto3 python -m unittest discover -s tests/scripts
```

The suite needs Terraform, TFLint 0.65.0 and Checkov 3.4.3 on PATH, and network access for `terraform init`. Set `GITHUB_TOKEN` so that `tflint --init` does not hit the GitHub rate limit. The suite runs about 15 minutes, because each check test renders a project and runs every tool on it. Run one suite at a time: the Terraform plugin cache is not safe for concurrent use.

`tests/fixtures/triggering/run.py` checks that each skill loads for the prompts it should answer. `tests/baseline-scenarios.md` holds the agent scenarios. See `tests/README.md`.

## Design rules

- **No common knowledge.** Each section has something that a model does not produce correctly without it.
- **Rules that can fail a build are checks, not prose.** The harness fails the build. The skills explain why.
- **Two instances from the first deploy.** A service always runs two copies at some moment (a rollout, a scale-out), so the templates run two and the verifier shows two answering. One is a recorded decision with a reason. See `docs/decisions/multi-instance.md`.
- **Cite sources.** Facts carry a link and the date someone verified them. `tests/scripts/test_docs.py` fails on a verification date older than one year.

## Credits

- DynamoDB modeling patterns: [Alex DeBrie](https://www.alexdebrie.com/), author of [The DynamoDB Book](https://www.dynamodbbook.com/)
- Serverless and Lambda patterns: [Yan Cui (theburningmonk)](https://theburningmonk.com/)
- The account review report's Agent panel (point at text or a finding, send it to the agent, which long-polls for the owner's message and replies in the page): [lavish-axi](https://github.com/kunchenguid/lavish-axi) by [kunchenguid](https://github.com/kunchenguid)
