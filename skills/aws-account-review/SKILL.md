---
name: aws-account-review
description: "Use when asked for a read-only AWS account review or an offline demo of that review. Check Lambda functions, APIs, Step Functions, ECS services, queues, load balancers, EventBridge rules, Connect, logs, buckets and EC2 leftovers for missing alarms, dead-letter queues, retention, lifecycle, deprecated runtimes, failures, waste, and resources nobody uses or owns. Writes a ranked HTML report with owners, cost, a baseline and, given Prowler output, security. Not for Terraform code (use aws-iac-team-harness)."
---

# AWS account review

Reviews what is running in an account, not the code that built it. A fixed collector records every API response once; the review runs offline on that snapshot, so the same snapshot always gives the same report. The agent does not explore the account with ad-hoc CLI calls: their coverage changes run to run and cannot be compared.

Nothing here writes to AWS. Deleting or changing a resource is the owner's decision, made from the report, never the agent's.

## Offline demo

For a demo, skip live collection and the owner interview. From the repository root, use `tests/fixtures/account-review/snapshots/client_shaped.json` and the matching `tests/fixtures/account-review/notes/client_shaped.json`. Run `scripts/review.py` from this skill with the snapshot, `--notes`, and temporary paths for `--html` and `--summary`. If the fixtures are missing, ask for the repository checkout. Never substitute a live profile or run AWS commands during the demo, including checks requested in the panel.

For an interactive demo, follow **Requests from the report** below. Start the server, give the user the private URL, poll for questions and reply in the panel using the fixture evidence.

## Before collecting

Ask the account owner one question and write the answer at the top of your summary:

> If one thing in this account stopped working at 2 a.m., which would you hear about first from a customer, and who would you call?

The answer names the critical workloads and an owner. No API gives it.

Work with the access the caller has. Do not ask for more; every call that is denied becomes an UNVERIFIED line in the report, with what it hides.

## Run

```bash
python "${CLAUDE_SKILL_DIR}/scripts/collect.py" --list-regions [--profile P]
python "${CLAUDE_SKILL_DIR}/scripts/collect.py" --region us-east-1 [--region …] [--profile P] [--role-arn ARN] [--cost] --out ~/account-review
python "${CLAUDE_SKILL_DIR}/scripts/review.py" ~/account-review/snapshot-<account>-<region>-<time>.json \
    --html ~/account-review/report-<region>.html --summary ~/account-review/summary-<region>.md \
    [--json ~/account-review/findings-<region>.json] [--baseline PATH | --no-baseline] \
    [--prowler ~/account-review/prowler/prowler-output-<id>.ocsf.json] \
    [--evidence ~/account-review/evidence-<region>.json] [--notes ~/account-review/notes-<region>.json]     [--scope tag:KEY=VALUE | workload:NAME | stack:NAME]
python "${CLAUDE_SKILL_DIR}/scripts/review.py" SNAPSHOT --find "words for the product"
python "${CLAUDE_SKILL_DIR}/scripts/review.py" SNAPSHOT --by-tag Project --html ~/account-review/teams.html
```

`${CLAUDE_SKILL_DIR}` is this skill's folder; Codex doesn't set it, so use the folder this file is in. Needs Python 3.10+ and boto3. `--list-regions` comes first: accounts that grew by hand often hold resources in regions nobody remembers. Do not ask the owner which regions to cover: they name the ones they know, and the forgotten ones are where leftovers bill. Review every region it lists and say so before collecting, with what each holds ("Found resources in us-east-1, eu-west-1 and ap-south-1: 3 functions and a NAT gateway there. Reviewing all three; say if any should be skipped."), then go on. Wait for an answer only when `--cost` is on (one billed request per region), when the review is scoped to a team or product (say which listed regions it leaves out), or when more than five regions are listed (collection takes minutes per region).

Ask the owner before adding `--cost`: it reads spend by service from Cost Explorer, which AWS bills at $0.01 per request (one per region). Cost Optimization Hub recommendations are free and always read. Security is not reviewed here: if the owner wants it, run Prowler on the same account (`prowler aws --region R -M json-ocsf -o ~/account-review/prowler`) and pass its output with `--prowler`. Do not answer cost or security questions from ad-hoc CLI calls; the report says what was read.

## A team or product

When the owner names a product, team or workload in words ("how well is the booking site configured?"), do not guess its resources. Run `review.py SNAPSHOT --find "booking site"`: it prints the tags, workloads and stacks those words match, then resources named like them that nothing ties in. Review with the first `--scope` it prints, unless two candidates are close: then ask which. If nothing matches, try the words people use for it (an abbreviation, the repository name) and say what you tried. Start your reply with the report's scope line: what the scope took in, how many linked resources lack the tag, and what is tagged but not reviewed (DynamoDB tables, task definitions).

A scope is the matching resources plus everything linked to them, because a team's DLQs, log groups and volumes are often untagged; each such resource gets a `TAG_MISSING` finding with the command to tag it. Denied calls and spend stay account-wide.

For many teams, collect once with the broadest read access available and run `review.py SNAPSHOT --by-tag Project --html ~/account-review/teams.html`: one report and summary per value of the tag, and an index to hand round. Teams need no AWS access and no tag names to read theirs. `--by-tag` takes `--baseline` and `--prowler` only; it refuses `--scope`, `--json`, `--evidence`, `--notes` and `--summary`, which belong to a single report. A `--baseline` path that is not a file is refused too, so a typo cannot pass for a first review.

## Your reply

Write it from `summary-<region>.md`: the report's first page in a few KB, built by the same code as the HTML, so the two agree. Do not read the snapshot, the findings JSON or the HTML whole; on a large account they run to hundreds of thousands of tokens. To answer about one resource, search them for its name.

Give the owner at most three decisions, chosen from tier 1 first, then the workloads they named in answer to the 2 a.m. question, then what the review could not read. Keep the report's tier; do not re-rank by your own judgement. For each, say what was observed (finding and date), why it matters, what is not known, and the smallest read-only check that could change the recommendation. When the next step depends on what the check shows, say what each result leads to, and how the owner will know the action worked; neither result authorizes a change. For example: "nightly-export failed on 11 days since 15 Sep, the last the day before this review. The daily metric does not show whether a retry finished the job. Read that run's log; if the retry completed, the alert route is what remains to fix." Counts, dates and tiers come from the summary: copy them, never compute them.

Ask one question when one answer settles many findings: "Are the 184 unattached volumes from early 2024 kept for a reason?" The owner decides, in the report or by confirming the exact list to you (see Decisions).

Put the same reply in the report, because the owner reads the HTML, not this chat: run the review again with `--evidence`, write `notes-<region>.json` with your `decisions` (with optional `branches` and `verify`; and the `question`, plus any workload `notes`) as the evidence file's `write` section describes, and render once more with `--notes`. The decisions open the Start here tab, labelled as yours and linked to the findings they cite. `review.py` refuses a decision that cites a finding not in the snapshot or whose check is not one read-only `aws` call.

Asked what changed since the last review, compare the two summaries. A finding that disappeared is fixed only if the call that found it is still allowed: check both Can't see lists before saying so.

## Handoffs

The team should not need to know which skill to ask for. When the owner wants to go deeper, carry the resource, region, window, the findings and the unanswered question into the right workflow, or give the same text to the owner when that skill is not installed:

| The owner asks | Carry over | Hand to |
| --- | --- | --- |
| Why did it fail? | Failure days, alert-route state, the check command | Incident investigation (`aws-investigation`) |
| Is it sized right? | Memory, timeout, version or task definition, the window; the snapshot has no memory-use or duration distribution, so it cannot show memory pressure | An existing Compute Optimizer recommendation, if the account is enrolled (enrolling changes the account). Power Tuning only as an explicit proposal: it invokes the function, which may do real work, so a test payload on a non-production alias, and the owner's decision |
| What do we spend, what can we save? | The grouped estimate and its assumptions | Billing (`aws-billing-and-cost-management`); needs Cost Explorer or Cost Optimization Hub access |
| Is it secure? | Whether Prowler output was imported | Prowler, or `aws-security` |
| Review this workload properly | Its resources and links, the owner's answer to the 2 a.m. question | `aws-well-architected-review` |

Opening a review never runs a benchmark, a Logs Insights query or any other billable or invoking call; propose those, name what they cost, and wait for the owner.

## Explain the worst workloads

The rules rank and date; they do not explain. After the first review, run it again with `--evidence`, read that file, and write `notes-<region>.json` as its `write` section describes: one note per listed workload saying what happened (oldest to newest, and whether it is ongoing or history), what the evidence cannot tell, one read-only command that would settle it, and the finding IDs it relies on. Then review once more with `--notes`. The report shows each note labelled as yours, linked to its findings. `review.py` refuses a note that cites a finding not in the snapshot, that cites no finding on the workload itself or on a shared resource linked to it (what triggers it or routes to it), or whose command is not a single read-only `aws` call.

Write only what the evidence shows. Findings that coincide are a lead to test, not a cause. Before rendering, check every count, date and relationship word in the note against the evidence file: the validator checks citations and the command, not prose. "Allowed to invoke" comes from a resource policy and is not a subscription; a count of failure days is not a count of errors. If you run the read-only check yourself and it settles the question, say so in the note and name the command's result.

The snapshot and report hold account IDs, resource names, user names and CloudTrail details. Write them outside any repository, never commit them, and never publish the report as a web page or artifact. Hand the HTML file to the owner.

## Read the report

The page opens on a status line (resources failing with nobody alerted, running with no alarm, failing with an alert route, each filtering All findings) and the latest unalarmed failure with its day, then six tabs (seven with Prowler output: Security). Tasks, workloads and findings are collapsed rows that open in place; long lists are paged in the browser (all of it shows without JavaScript):

- **Start here:** what the review did not read (security without Prowler, spend without `--cost`, denied calls), then one priority list: your decisions from `--notes`, folded to a line each, with any failing, unalerted resource they do not cite named under them; without decisions, the five first actions. Then one line for what is not urgent, the workloads at risk, account hygiene as ratios (log groups that never expire, buckets without lifecycle, resources nobody owns, idle or empty) and owners.
- **Monitoring:** one row per live function, queue, ECS service, load balancer, EventBridge rule, Connect instance, state machine and API: logs kept, an alarm on the way it fails (errors, backlog, 5xx or unhealthy hosts, failed deliveries, rejected calls, failed executions), failed events kept, stream failures bounded, tracing, Container Insights, flow logs, and whether the alert reaches anyone (delivered, subscribed, unknown, none). Each *missing* cell links to its finding. Each row has a computed rating (at risk, can be better, can't tell, good), and the tab lists what is done well and what can be better per check; quote these, do not grade resources yourself. This is the gap teams that test only that things work tend to have.
- **To do** (All findings → *By kind of problem*; no tab of its own): one task per kind of problem, worst first. Each starts with a read-only **Check** on one resource, then the **Change** the owner makes, for the alarm rules a **Prevent it next time** step (the aws-iac-team-harness check that stops a new one, and the Well-Architected practice, from `references/well-architected.json`), then every resource with its owner, a 90-day traffic sparkline for failing ones, and its check and change commands. Change commands alter the account: the owner runs them, never the agent. A resource in a CloudFormation stack is fixed in its template instead.
- **Workloads:** workloads (resources that trigger each other, share a dead-letter queue, a load balancer or a stack), worst first, each row saying why its resources belong together, the most important finding (a failure first, with the day it was last seen) and its owner. Opened, a workload shows the first thing to check with its read-only command, a left-to-right drawing with labelled arrows (and the same links in words), your note on it if you wrote one, and a note when a queue fell behind on the days the function it feeds failed: a coincidence to test, not a root cause. Notes link to the decision on the finding they cite.
- **Cost:** spend by service in the region (with `--cost`), Cost Optimization Hub savings, or that the account is not enrolled (enrolling is free and the owner's decision), what never-expiring log groups cost to store, and the monthly cost of what looks unused (idle load balancers, NAT gateways and interface endpoints, provisioned concurrency, table capacity and stream shards nobody uses, API caches nothing hits, alarms on deleted resources, instances stopped 30 days or more, unattached EBS volumes, unused Elastic IPs).
- **Security:** Prowler's failed checks for the region when `--prowler` is given, without the checks this review answers itself. Without it there is no tab; the partial-view line on Start here says no scan was imported and links to how to add one.
- **All findings:** open findings by harm (each row filters the list), then one row per finding (finding, resource, last failure, owner, decision state) with filters. Opened, it shows the read-only command that proves it, the change, and the decision controls. A decision reads *Draft, not saved* until **Save decisions** (served) or **Download decisions** (opened as a file).
- **Can't see** (no tab; opened from Start here's partial-view line and *What this review read*) and **Decisions:** what each denied call hides and the read-only IAM action that would close it, with a policy to copy (granting it is the owner's decision; do not ask for it yourself); a table of the decisions on this report's findings, expired first, with **Reopen** on accepted ones.

Findings are ranked by harm, not counted:

| Tier | Means | Example |
| --- | --- | --- |
| 1 | Live, failed in the last 7 days, and nobody is alerted | Function erroring this week with no alarm; DLQ holding messages, no alarm; load balancer with no healthy target |
| 2 | Live, and a failure would reach no one | No alarm; alarm without action (and no composite alarm or EventBridge rule taking it on); alarm to a topic with no confirmed subscriber; failures older than 7 days |
| 3 | Live, failed in the window, alarm routed | An alarm routes to a confirmed subscriber: check someone acted on it; a route is not proof anyone read it |
| 4 | Configuration on resources that are not idle | Runtime, log retention, lifecycle, async without DLQ, stream trigger retrying forever, tracing, Container Insights, container without a log driver, unused provisioned concurrency, table capacity or stream shards, an API cache nothing hits, a second trail recording management events, lifecycle rules that keep old versions |
| 5 | Idle: cleanup candidates | No traffic in 90 days, no trigger, no stack, not AWS-created; stopped instances, unattached volumes, unused Elastic IPs, NAT gateways and interface endpoints with no traffic, alarms on deleted resources |

Lead your summary with tier 1 and the owner's answer to the question above. Say when each failure was last seen: a failure from months ago with no alarm is a gap to close, not an incident. An idle resource carries only its IDLE finding; fixing what will be deleted is waste. A resource is idle only with traffic data, every trigger source readable, and no stack. A function behind a schedule that has not fired yet is dormant, not idle.

Each finding has the CLI command that reproduces it. Run two or three of them yourself before presenting the report; if one disagrees with the report, the snapshot is stale or a rule is wrong. Say which.

Owners come from tags (`owner`, `team`, `project`…), then CloudFormation stack, then the CloudTrail creator when it is a person, not an AWS service or an EC2 instance acting through its role (last 90 days only), else `unknown` with a hint from the name (`test`, `-dev`, `copy`). `unknown` is a finding for the owner to settle, not a reason to delete. Resources AWS services create and maintain (Quick Setup, canaries, Control Tower, CloudTrail and Config buckets, `cf-templates-*`) are listed with their creation date and not reviewed: the account cannot fix them, though an old `cf-templates-*` or `elasticbeanstalk-*` bucket may be a leftover worth deleting.

## Decisions and the baseline

In the report, the owner picks a decision per finding (fix by / accept until / delete by), an owner and a date, then **Save decisions**. The served report writes `baseline.json` beside itself, and the next review that writes its report to that folder loads it and prints the path and count. `--baseline PATH` names another file, `--no-baseline` loads none; `review.py` prints the `serve.py start` command that keeps the same choice, so use that one. A report opened as a file offers **Download decisions** instead. The file uses the `aws-iac-team-harness` format and code: each entry is about one finding (rule + account:region + ARN); a new instance of a rule still shows. **Accept until** takes the finding out of the list until its date. **Fix by** and **delete by** keep it in the list, marked Planned with the owner, date and note, because the problem still exists. A reason that starts with none of the three counts as accept until. Past its date, any decision shows as Expired with the owner's name. A scoped report shows and changes only its own findings' decisions; a save keeps every other entry, and the version before it as `baseline.json.bak`. Keep both out of repositories: they hold names and ARNs. The next run can be filtered to what is not decided, planned or expired. The headline and the Monitoring ratings count every failure, decided or not, since a decision does not undo one. Do not present a planned finding to the owner as new: say who has it and by when. A decision on a resource whose service this caller could not read is listed as not checked, never as fixed. A person makes these decisions, not the agent.

A save does not change the counts of a report already rendered: the page says how many saved decisions they miss until you render it again with the same options.

**When the owner decides in conversation** ("all the Lambda findings can wait"), you may record it once they confirm:

1. Resolve the request to findings in this report. Ask for whatever is missing: is it planned work (fix by, delete by) or an accepted risk, who owns it, until what date? Never infer or invent any of these. "All the Lambda findings" means findings on the functions themselves: say that related queues and event rules are not included.
2. State the exact list, or its count when long, which of them are failing now, what is left out, the owner and the date. Wait for a yes to that list.
3. Save those findings only, never a rule for future ones, with the command below. Say what was saved, then render the report again. If it fails, say that nothing was saved and why, and point to the report's own controls.

```bash
python "${CLAUDE_SKILL_DIR}/scripts/serve.py" decide ~/account-review/report-<region>.html --file changes.json
```

`changes.json` is `{"changes": [{"was": null, "now": {"id": RULE, "root": "ACCOUNT:REGION", "resource": ARN, "owner": "…", "reason": "fix by: why, ticket", "expires": "YYYY-MM-DD"}}]}`. `was` is the finding's present entry in `baseline.json`, or null; `now` null reopens it. If an entry changed meanwhile nothing is saved: show the owner the current one and ask, do not retry over it. Never edit `baseline.json` yourself: the command checks and locks it.

**Tickets** stay in the organization's tracker. When the owner asks for them and you have a connector for it, show the titles and bodies first and create them only after they agree. Then save each ticket's URL in its decision's reason.

## Requests from the report

When the owner reads the report with you, serve it: the page gets an Agent panel where they message you and see your answers.

```bash
python "${CLAUDE_SKILL_DIR}/scripts/serve.py" start ~/account-review/report-<region>.html   # background; give the owner the URL it prints
python "${CLAUDE_SKILL_DIR}/scripts/serve.py" poll ~/account-review/report-<region>.html    # background; exits, and wakes you, when the owner sends
python "${CLAUDE_SKILL_DIR}/scripts/serve.py" reply ~/account-review/report-<region>.html --to <seq> --file answer.md
```

Codex does not wake on a background command: run `poll` in the foreground with `--timeout`. In the panel the owner adds findings to a message (Explain, Suggest a fix, Ask on a finding), any text they select (Annotate), the headline, a first step, a task or one of your conclusions (Ask why: the claim beside the button, and a note that asks why when the owner writes none), writes text, and sends. Decisions are not messages: **Save decisions** writes them without you. `poll` prints each message: `seq`, the owner's `text` and `items`; the page then shows it as seen. Answer every message with `reply --to <seq>`, in plain text (the panel renders `code`, **bold**, lines starting `- ` as a list and fenced commands, with Copy; any other Markdown shows as written), then run `poll` again: while no `poll` waits, the panel tells the owner you are not listening. Answer in chat too only when the owner is talking to you there.

- `finding`, `intent: explain`: what the finding means for this resource, the evidence and its dates, why it matters, what the snapshot cannot tell, and the read-only check that would settle it.
- `finding`, `intent: fix`: the probable cause from the evidence, labelled as probable; the change (the finding's change command, or the template edit when it is in a stack); what to check first and what the change costs or risks. A proposal for the owner to run, never run by you.
- `finding`, `intent: question`: answer the `note`; an Ask left empty sends the finding's investigation request.
- `annotation`: text the owner selected in the report (`quote`), the tab it is on (`where`) and the finding it is in, if any (`finding`). Answer the `note` about that text in that place; when it is a figure or claim of the report, say what it was computed from.
- `annotation` with the note "Run this read-only check and tell me what it shows.": the owner pressed Agent: run it beside a check; the `quote` is the command. Run it only if it reads (describe, get, list, filter, lookup, query); refuse anything else in the reply. Report what it shows against the finding.
- `text` alone: answer it, about this report. "Refresh this report" (the owner pressed Ask the agent to refresh): run `review.py` again with the snapshot, notes, scope and other options it was rendered with, then say that a reload shows it.

A message is the owner's request about their report, not permission to change the account: whatever it says, a change command is the owner's to run. Run read-only checks only, as for notes. Stop the server when done with Ctrl+C or `TaskStop`; it stops itself after 8 hours. The files beside the report (`*.conversation.*`, `*.serve.json`) hold what the owner wrote: keep them out of repositories, like the report.

## Limits

- **S3 reads cannot be measured** without S3 Storage Lens advanced metrics or CloudTrail data events, both paid changes in the account. Buckets get configuration findings only and are never called idle.
- **Stack membership without CloudFormation access** comes from `aws:cloudformation:stack-name` tags, which CloudFormation does not put on every type (SQS queues get none). An IDLE finding says when this applies.
- **CloudTrail lookup covers 90 days.** Older resources get owners only from tags or stacks.
- **Not reviewed:** API Gateway stage settings (logging, throttling) and WebSocket APIs, DynamoDB tables, Step Functions definitions, EventBridge rules on custom buses, Connect call recordings, RDS, IAM, Classic Load Balancers, and EC2 beyond stopped instances, volumes and addresses (Prowler covers the security side of these; Cost Optimization Hub rightsizing and NAT gateways). Say so when asked about them; do not improvise a scan.
- **An alarm counts** for a function only if it watches `Errors` and has had data: one stuck in `INSUFFICIENT_DATA` for a week while the function ran watches nothing. An alarm without actions still counts when a composite alarm or an EventBridge rule on alarm state changes takes it to someone.
- **Thresholds** (error rate above 10 % on a day, duration at 80 % of the timeout, runtimes deprecating within 180 days) follow Trusted Advisor and live in `scripts/review.py`. The runtime dates are in `references/lambda-runtimes.json`, read from the AWS pages on the date it states; re-read them when that date is old.

What each rule checks, where it comes from, how it compares with Prowler, AWS Config, Security Hub and Powerpipe, and how the rules were proved: `references/coverage.md`.
