# Planted fixture for `aws-account-review`

`sandbox/main.tf` plants known misconfigurations and known-good resources; `expected.json` lists exactly what the
review must find, with tiers. `score.py` compares. `snapshots/` holds redacted snapshots of one run, so the unit tests
(`tests/scripts/test_account_review.py`) score offline.

## Re-run against AWS

Use a sandbox region with no Lambda functions, queues, ECS clusters or log groups: every finding there is scored.
About 100 resources; two Fargate tasks, two load balancers and provisioned concurrency cost about $2 a day. Destroy after the run.

```bash
cd tests/fixtures/account-review/sandbox
AWS_PROFILE=sandbox terraform init
AWS_PROFILE=sandbox terraform apply -var "my_ip=$(curl -s https://checkip.amazonaws.com)"

# traffic: live, failing and DLQ conditions
for f in arv-good arv-no-alarm arv-no-retention arv-old-runtime arv-alarm-no-action arv-dead-topic arv-duration-only arv-desk-api; do
  aws lambda invoke --function-name $f out.json; done
aws lambda invoke --function-name arv-provisioned --qualifier live out.json
for i in 1 2 3; do curl -s "http://$(terraform output -raw empty_lb_dns)/"; done   # 503: no target
for i in 1 2 3 4 5; do aws lambda invoke --function-name arv-failing out.json; done
for q in arv-orders arv-good-queue arv-no-dlq arv-desk-jobs; do u=$(aws sqs get-queue-url --queue-name $q --query QueueUrl --output text)
  for i in 1 2 3; do aws sqs send-message --queue-url "$u" --message-body "{\"n\":$i}"; done; done
for m in arv-flow-failing arv-flow-failing arv-flow-failing arv-flow-good arv-flow-good; do
  aws stepfunctions start-execution --state-machine-arn "arn:aws:states:us-west-2:$(aws sts get-caller-identity --query Account --output text):stateMachine:$m"; done
for i in 1 2 3 4 5; do curl -s "$(terraform output -raw http_api_url)"; curl -s "$(terraform output -raw rest_api_url)"; done  # 500s, 200s
aws dynamodb put-item --table-name arv-stream-src --item '{"id":{"S":"poison"}}'   # arv-failing retries it forever
# EventBridge needs no traffic: arv-events-refused fires every minute and every delivery is refused (no invoke
# permission); arv-events-good fires every 5 minutes with a DLQ and an alarm.
# wait about 7 minutes for the metrics, then:

S=../../../../skills/aws-account-review/scripts
python $S/collect.py --profile sandbox --region us-west-2 --cost --out /tmp/arv/admin
python $S/collect.py --profile sandbox --role-arn "$(terraform output -raw client_shaped_role_arn)" --region us-west-2 --out /tmp/arv/client
python $S/review.py /tmp/arv/admin/snapshot-*.json --html /tmp/arv/admin.html --json /tmp/arv/admin.json
python $S/review.py /tmp/arv/client/snapshot-*.json --html /tmp/arv/client.html --json /tmp/arv/client.json
python ../score.py /tmp/arv/admin.json admin
python ../score.py /tmp/arv/client.json client_shaped
python $S/review.py /tmp/arv/admin/snapshot-*.json --find "arv desk"   # tag, workload, stack, then arv-desk-legacy

# to refresh the committed snapshots (fake account ID, no personal names, IPs or keys):
python ../redact.py /tmp/arv/admin/snapshot-*.json ../snapshots/admin.json
python ../redact.py /tmp/arv/client/snapshot-*.json ../snapshots/client_shaped.json

AWS_PROFILE=sandbox terraform destroy -var my_ip=0.0.0.0
# created by Lambda and Container Insights, not Terraform; the first never expires
for g in /aws/lambda/arv-no-retention /aws/ecs/containerinsights/arv-good/performance; do
  AWS_PROFILE=sandbox aws logs delete-log-group --region us-west-2 --log-group-name "$g"; done
```

`arv-client-shaped` is `ReadOnlyAccess` with an explicit deny for what a real client user was denied (SNS
subscriptions, CloudFormation, API Gateway, DynamoDB, `DescribeTrails`, Config, Security Hub, Compute Optimizer, Health,
Cost Explorer, IAM). Its expected findings differ from the admin run in two ways, both written in `expected.json`.

Amazon Connect is not planted: an account provided by AISPL (AWS India) may not create Connect instances, so the Connect rules are proved with injected metrics in `EventBridgeConnectTest`.
