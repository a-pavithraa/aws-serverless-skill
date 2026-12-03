# Access control, adoption and events

## Security profiles and access-control tags

| Rule | Effect |
| --- | --- |
| Several tags on one profile | AND: the user sees only resources that carry all the tags |
| Several profiles on one user | OR: the user sees resources allowed by any of them |
| A tagged and an untagged profile grant the same permission | Connect enforces the untagged profile, so the tag restriction is lost for that permission |
| Tags per profile | At most 4 |
| Tagged profiles per user | At most 7 |

> *Source: [Tag-based access control](https://docs.aws.amazon.com/connect/latest/adminguide/tag-based-access-control.html) · verified 2026-11-15*

A pattern for department supervisors:

- One security profile per department, carrying one tag (`dept = billing`). A supervisor of two departments gets two profiles.
- The same tag on the department's queues, routing profiles and users.
- Only the supervisor permissions in the tagged profiles. Keep the base agent profile free of permissions that overlap them, because the untagged profile wins.

When a resource type is in `tag_restricted_resources` and no resource of that type carries the tag, the user sees none of them. Tag the existing queues before you restrict `Queue`. That is a reason to adopt queues that were built in the console.

Tag values match case-sensitively. Code that looks up `dept = billing` does not find a profile tagged `dept = Billing`. Pick one case in a variable validation, and make the lookup fail closed when no profile matches.

A profile name that is derived from a variable forces replacement when the variable changes. Connect will not delete a profile that is still assigned to a user, so set `create_before_destroy = true`.

### Setting the tags without `awscc`

`aws_connect_security_profile` has no tag-restriction arguments, verified 2026-11-15. The fallback:

```hcl
resource "terraform_data" "access_control" {
  for_each = var.departments

  triggers_replace = {
    profile = aws_connect_security_profile.supervisor[each.key].security_profile_id
    tag     = "${var.dept_tag_key}=${each.key}"
  }

  provisioner "local-exec" {
    command = "aws connect update-security-profile --instance-id ${var.instance_id} --security-profile-id ${self.triggers_replace.profile} --allowed-access-control-tags ${self.triggers_replace.tag} --tag-restricted-resources User Queue RoutingProfile"
  }
}
```

This is not drift-detected. Prefer `awscc_connect_security_profile`. If you use the fallback, run a scheduled check that compares `aws connect describe-security-profile` with the code.

## Users

- On a SAML instance, the username is the federation identifier. Connect rejects `identity_info.email` with "Email is not required for this directory type".
- Generate the users map from the identity provider's groups (for example, a script that writes `users.auto.tfvars.json`). Do not keep a hand list.

## Adopting console-built resources

```hcl
import {
  for_each = var.hours_of_operation
  to       = aws_connect_hours_of_operation.this[each.key]
  id       = "${var.instance_id}:${each.value.hours_of_operation_id}"
}
```

- Import IDs are `<instance_id>:<resource_id>`.
- Add `prevent_destroy` to adopted queues and hours. Flows and campaigns point at their IDs, and removing a map entry must fail, not delete.
- Copy the existing values (description, tags, outbound caller config) into the configuration before the first apply. Otherwise the first apply changes them.

## Approved origins

An embedded CCP (Streams) loads only from an approved origin of the instance. Use `awscc_connect_approved_origin`. Without Cloud Control access, a `terraform_data` with `associate-approved-origin` on create and `disassociate-approved-origin` on destroy works. Put the region, instance and origin in `input`, and reference them as `self.input` in the destroy provisioner. A destroy provisioner cannot read variables.

- **Add every origin exactly, with its port.** Connect answers with a `frame-ancestors` header that lists only the approved origins. `http://localhost:5173` does not cover `http://localhost:5174`, so a second local dev server or a worktree on another port gets a blank softphone. The browser console names the blocked origin (observed 2026-11-22).
- **The CCP must live in a page that does not reload.** The softphone's audio runs in the CCP iframe, so a reload or a page navigation drops a call in progress. In a multi-page application, host the CCP in a top-level shell and load the other application in a pane beside it, not the other way round.
- **Startup is slow.** After a SAML sign-in, the CCP took 20 to 77 seconds to initialize (measured 2026-11-03). Give the application's readiness deadline that margin, and count it from `onInitialized`, not from page load.

> *Source: [Approved origins for integrated applications](https://docs.aws.amazon.com/connect/latest/adminguide/app-integration.html) · verified 2026-11-28*

## Reading recordings and analysis files

- **Recordings are SSE-KMS objects, whatever the bucket default says.** Connect encrypts each recording at the object level, by default with the AWS managed key `aws/connect` (observed 2026-10-26 on a real recording object). A bucket that shows SSE-S3 as its default still holds KMS objects. The reader needs `kms:Decrypt` on that key, through S3 (`kms:ViaService = s3.<region>.amazonaws.com`). An AWS managed key's policy cannot be changed, and does not need to be. When the instance uses a customer managed key instead, the role may also have to be named in the key policy, which the application team usually cannot read (`kms:GetKeyPolicy` denied). Ask the platform team to confirm it, and read a 503 on recording playback as this before anything else.
- **Grant analysis files by prefix.** The Contact Lens files are under `Analysis/Voice/<yyyy>/…`, and the redacted copies under `Analysis/Voice/Redacted/…`. `s3:GetObject` on `Analysis/Voice/2*` reads the originals and leaves out `Redacted/`. `s3:ListBucket` needs `s3:prefix` conditions for the same prefixes. A grant on the recordings prefix does not cover `Analysis/`.
- **Voice analysis has no read API after the call.** `connect:ListRealtimeContactAnalysisSegmentsV2` is for chat and returns `InvalidRequestException` for voice; the voice API is `connect-contact-lens:ListRealtimeContactAnalysisSegments`, and its "24 hours" is the real-time session expiring. The file under `Analysis/Voice/` is the durable record, so the integration point is the S3 object and its `Object Created` event. A transfer creates a second contact id, and analysis does not carry over except queue to queue. Contacts under about 30 seconds end with `INSUFFICIENT_CONVERSATION_CONTENT`. AWS states that redaction does not meet HIPAA de-identification, so redacted transcripts stay PHI ([sensitive data redaction](https://docs.aws.amazon.com/connect/latest/adminguide/sensitive-data-redaction.html), verified 2026-12-02).
- **The metrics APIs take ids, not tags.** Tag-based access control scopes the Connect console and CCP only. `GetMetricDataV2` and `GetCurrentUserData` take agent, queue and routing profile ids, so the backend resolves tags to ids itself, and must pass explicit agent ids: a `ROUTING_PROFILE` filter with `AGENT` grouping returns per-agent numbers for agents the caller was never authorized for. `GetCurrentUserData` returns only agents with an active session. Quotas are per account and region, shared by every console, dashboard and job: 2 requests/s for most operations, `GetCurrentMetricData` 5/s, and `SearchContacts` 10/s within a two-week window but 1/s beyond it. Poll once server-side and fan out; a dashboard that polls from each browser exhausts the bucket within a few sessions.

> *Sources: [Contact recordings](https://docs.aws.amazon.com/connect/latest/adminguide/about-recording-behavior.html) · verified 2026-11-28; [Connect API throttling quotas](https://docs.aws.amazon.com/connect/latest/adminguide/amazon-connect-service-limits.html) · verified 2026-12-02*

## Contact events to SQS

```hcl
event_pattern = jsonencode({
  source        = ["aws.connect"]
  "detail-type" = ["Amazon Connect Contact Event"]
  resources     = [local.instance_arn]
})
```

- Events are emitted on a best-effort basis and are not ordered. Use the event timestamp, and make the consumer idempotent.
- A queue policy lets `events.amazonaws.com` send, with `aws:SourceArn` equal to the rule ARN.
- Connect needs no role or setting to publish contact events to the default bus. An SQS target needs no target role and no `iam:PassRole`: with no `RoleArn`, EventBridge uses the queue policy.
- `events:PutRule` on an existing name overwrites that rule. Scope the deployer's grant to `rule/<prefix>-*`, never `rule/*`, or a typo replaces another team's rule.
- A local backend can consume the events, because it polls SQS over HTTPS. Nothing in AWS has to reach the developer's machine. The developer's identity then needs `sqs:ReceiveMessage`, `sqs:DeleteMessage` and `sqs:GetQueueAttributes` on that queue. **Never point it at the environment's queue**: SQS hands each message to one consumer, so a local run and the deployed task each miss events. Give each developer a rule, queue and DLQ of their own with the same pattern, and delete them when done. Reading a queue by hand with `receive-message` also counts toward `maxReceiveCount`; five CLI reads move a message to the DLQ before the application sees it.
- The `campaign` field on a contact is set only for calls that the outbound campaigns engine places (progressive, predictive). A preview call that the agent dials from the CCP is an ordinary outbound contact with no campaign field. Join campaign calls on your own record of the dial, not on that field.
- EventBridge does not retry a permission error or a missing target, and drops the event when the target has no DLQ. The queue's own redrive DLQ does not see those events. Set `dead_letter_config` on `aws_cloudwatch_event_target`, and alarm on the rule's `FailedInvocations`.
- An SQS target encrypted with a customer managed key needs a key policy statement that allows `events.amazonaws.com` to use `kms:Decrypt` and `kms:GenerateDataKey`. Without it, delivery fails. SSE-SQS avoids this.
- Alarm on the DLQ depth (`ApproximateNumberOfMessagesVisible > 0`). Messages left in a DLQ expire at the end of its retention period.
- **Adopting a rule, target and queue built by hand** shows a diff or a replacement on three attributes unless you match them: the target's `target_id` (a changed id replaces the target), the queue policy statement `Sid`, and `max_message_size` (the SQS default is 1 MiB, the provider's default 256 KiB).

### Outbound campaigns

- Campaign contact events carry `detail.campaign.campaignId`; select them with `"campaign": {"campaignId": [{"exists": true}]}` in the pattern.
- Enabling Outbound Campaigns creates `ConnectCampaignsRule-Account` and `ConnectCampaignsRule-Instance-*` (`ManagedBy: connect-campaigns.amazonaws.com`). Never edit them, and keep the deployer's `events:PutRule` scoped so it cannot.
- The KMS key chosen when campaigns are enabled cannot be swapped later without disabling the feature. With a customer managed key, the caller of `PutOutboundRequestBatch` also needs `kms:Encrypt`, `kms:Decrypt`, `kms:GenerateDataKey` and `kms:DescribeKey` on it, or the call fails with "Customer role does not have required permissions on the encryption key".
- A campaign keeps the outbound flow it was created with. After the flow id changes, only campaigns created later use the new flow.

> *Sources: [Contact events](https://docs.aws.amazon.com/connect/latest/adminguide/contact-events.html) · verified 2026-11-15; [EventBridge DLQs](https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-rule-dlq.html) · verified 2026-11-15; [EventBridge troubleshooting](https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-troubleshooting.html) · verified 2026-11-15; [EventBridge resource-based policies](https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-use-resource-based.html) · verified 2026-11-28*

### Contact Lens analysis files

Contact Lens writes post-call analysis files to the instance's S3 bucket under `Analysis/Voice/`, with redacted copies under `Analysis/Voice/Redacted/`. To consume them, turn on EventBridge notifications for the bucket, then match `Object Created` with a key wildcard that selects the files you want:

```hcl
detail = {
  bucket = { name = [var.recordings_bucket] }
  object = { key = [{ wildcard = "Analysis/Voice/2*_analysis_*.json" }] }
}
```

Until the bucket's EventBridge notifications are on, the rule exists and matches nothing. Check a pattern with `aws events test-event-pattern` before you rely on it. Turning the notifications on with `put-bucket-notification-configuration` replaces the bucket's whole notification configuration: read the current one, add `"EventBridgeConfiguration": {}`, and write the result back, or every existing SNS, SQS and Lambda notification on the bucket is gone.
