# Planted fixture for aws-account-review. Deploy only to an empty sandbox region: every finding in
# the region is scored against expected.json. Destroy after each run (two Fargate tasks run).

terraform {
  required_version = ">= 1.10"
  required_providers {
    aws     = { source = "hashicorp/aws", version = "~> 6.0" }
    archive = { source = "hashicorp/archive", version = "~> 2.7" }
  }
}

variable "region" {
  type    = string
  default = "us-west-2"
}

provider "aws" {
  region = var.region
  default_tags {
    tags = { review-fixture = "account-review" }
  }
}

data "aws_caller_identity" "current" {}

data "archive_file" "code" {
  type        = "zip"
  source_dir  = "${path.module}/src"
  output_path = "${path.module}/.build/code.zip"
}

locals {
  # name => planted condition. Every function gets a 14-day log group unless retention = false.
  functions = {
    "arv-good"            = { handler = "ok.handler", runtime = "python3.13", retention = true, tracing = true, alarm = "alerts" }
    "arv-no-alarm"        = { handler = "ok.handler", runtime = "python3.13", retention = true, tracing = false, alarm = "" }
    "arv-failing"         = { handler = "fail.handler", runtime = "python3.13", retention = true, tracing = true, alarm = "" }
    "arv-no-retention"    = { handler = "ok.handler", runtime = "python3.13", retention = false, tracing = true, alarm = "alerts" }
    "arv-old-runtime"     = { handler = "ok.handler", runtime = "python3.9", retention = true, tracing = true, alarm = "alerts" }
    "arv-alarm-no-action" = { handler = "ok.handler", runtime = "python3.13", retention = true, tracing = true, alarm = "none" }
    "arv-dead-topic"      = { handler = "ok.handler", runtime = "python3.13", retention = true, tracing = true, alarm = "nobody" }
    "arv-cron"            = { handler = "ok.handler", runtime = "python3.13", retention = true, tracing = true, alarm = "alerts" }
    "arv-orphan"          = { handler = "ok.handler", runtime = "python3.13", retention = true, tracing = true, alarm = "" }
    "arv-worker"          = { handler = "fail.handler", runtime = "python3.13", retention = true, tracing = true, alarm = "alerts" }
    # its only alarm watches Duration: errors reach nobody
    "arv-duration-only" = { handler = "ok.handler", runtime = "python3.13", retention = true, tracing = true, alarm = "alerts", metric = "Duration" }
    # 10 provisioned on alias live, one invocation: the busiest day uses 10 %
    "arv-provisioned" = { handler = "ok.handler", runtime = "python3.13", retention = true, tracing = true, alarm = "alerts" }
  }
  topics = { alerts = aws_sns_topic.alerts.arn, nobody = aws_sns_topic.nobody.arn }
}

resource "aws_iam_role" "fn" {
  name = "arv-fixture-fn"
  assume_role_policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "sts:AssumeRole", Principal = { Service = "lambda.amazonaws.com" } }]
  })
}

resource "aws_iam_role_policy_attachment" "fn" {
  for_each = toset([
    "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole",
    "arn:aws:iam::aws:policy/service-role/AWSLambdaSQSQueueExecutionRole",
    "arn:aws:iam::aws:policy/AWSXRayDaemonWriteAccess",
  ])
  role       = aws_iam_role.fn.name
  policy_arn = each.value
}

resource "aws_iam_role_policy" "fn_destination" {
  role = aws_iam_role.fn.id
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "sqs:SendMessage", Resource = aws_sqs_queue.good_dlq.arn }]
  })
}

resource "aws_cloudwatch_log_group" "fn" {
  for_each          = { for k, v in local.functions : k => v if v.retention }
  name              = "/aws/lambda/${each.key}"
  retention_in_days = 14
}

resource "aws_lambda_function" "fn" {
  for_each         = local.functions
  function_name    = each.key
  role             = aws_iam_role.fn.arn
  handler          = each.value.handler
  runtime          = each.value.runtime
  filename         = data.archive_file.code.output_path
  source_code_hash = data.archive_file.code.output_base64sha256
  timeout          = 10
  publish          = each.key == "arv-provisioned"
  tracing_config {
    mode = each.value.tracing ? "Active" : "PassThrough"
  }
  tags       = each.key == "arv-good" ? { owner = "platform-team" } : {}
  depends_on = [aws_cloudwatch_log_group.fn, aws_iam_role_policy_attachment.fn]
}

resource "aws_cloudwatch_metric_alarm" "fn_errors" {
  for_each            = { for k, v in local.functions : k => v if v.alarm != "" }
  alarm_name          = "${each.key}-${lower(lookup(each.value, "metric", "Errors"))}"
  namespace           = "AWS/Lambda"
  metric_name         = lookup(each.value, "metric", "Errors")
  dimensions          = { FunctionName = aws_lambda_function.fn[each.key].function_name }
  statistic           = "Sum"
  period              = 300
  evaluation_periods  = 1
  threshold           = 1
  comparison_operator = "GreaterThanOrEqualToThreshold"
  treat_missing_data  = "notBreaching"
  alarm_actions       = each.value.alarm == "none" ? [] : [local.topics[each.value.alarm]]
}

resource "aws_lambda_alias" "live" {
  name             = "live"
  function_name    = aws_lambda_function.fn["arv-provisioned"].function_name
  function_version = aws_lambda_function.fn["arv-provisioned"].version
}

resource "aws_lambda_provisioned_concurrency_config" "live" {
  function_name                     = aws_lambda_alias.live.function_name
  qualifier                         = aws_lambda_alias.live.name
  provisioned_concurrent_executions = 10
}

# Alarm chain that reaches a confirmed subscriber: Lambda subscriptions are confirmed on creation.
resource "aws_sns_topic" "alerts" {
  name = "arv-alerts"
}

resource "aws_sns_topic_subscription" "alerts" {
  topic_arn = aws_sns_topic.alerts.arn
  protocol  = "lambda"
  endpoint  = aws_lambda_function.fn["arv-good"].arn
}

resource "aws_lambda_permission" "alerts" {
  statement_id  = "sns-alerts"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.fn["arv-good"].function_name
  principal     = "sns.amazonaws.com"
  source_arn    = aws_sns_topic.alerts.arn
}

resource "aws_lambda_function_event_invoke_config" "good" {
  function_name = aws_lambda_function.fn["arv-good"].function_name
  destination_config {
    on_failure {
      destination = aws_sqs_queue.good_dlq.arn
    }
  }
  depends_on = [aws_iam_role_policy.fn_destination]
}

# Topic with no subscriber: alarms that notify it reach nobody.
resource "aws_sns_topic" "nobody" {
  name = "arv-nobody"
}

# A 60-day schedule that has not fired: dormant, never idle. Async trigger without DLQ or destination.
resource "aws_cloudwatch_event_rule" "cron" {
  name                = "arv-cron"
  schedule_expression = "rate(60 days)"
}

resource "aws_cloudwatch_event_target" "cron" {
  rule = aws_cloudwatch_event_rule.cron.name
  arn  = aws_lambda_function.fn["arv-cron"].arn
}

resource "aws_lambda_permission" "cron" {
  statement_id  = "events-cron"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.fn["arv-cron"].function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.cron.arn
}

# Queues
resource "aws_sqs_queue" "good_dlq" {
  name = "arv-good-dlq"
}

resource "aws_sqs_queue" "good" {
  name           = "arv-good-queue"
  redrive_policy = jsonencode({ deadLetterTargetArn = aws_sqs_queue.good_dlq.arn, maxReceiveCount = 3 })
}

resource "aws_cloudwatch_metric_alarm" "good_dlq" {
  alarm_name          = "arv-good-dlq-depth"
  namespace           = "AWS/SQS"
  metric_name         = "ApproximateNumberOfMessagesVisible"
  dimensions          = { QueueName = aws_sqs_queue.good_dlq.name }
  statistic           = "Maximum"
  period              = 300
  evaluation_periods  = 1
  threshold           = 1
  comparison_operator = "GreaterThanOrEqualToThreshold"
  alarm_actions       = [aws_sns_topic.alerts.arn]
}

# The good queue's backlog is watched too, so it stays free of findings.
resource "aws_cloudwatch_metric_alarm" "good_backlog" {
  alarm_name          = "arv-good-queue-backlog"
  namespace           = "AWS/SQS"
  metric_name         = "ApproximateAgeOfOldestMessage"
  dimensions          = { QueueName = aws_sqs_queue.good.name }
  statistic           = "Maximum"
  period              = 300
  evaluation_periods  = 3
  threshold           = 900
  comparison_operator = "GreaterThanThreshold"
  alarm_actions       = [aws_sns_topic.alerts.arn]
}

resource "aws_lambda_event_source_mapping" "good" {
  event_source_arn = aws_sqs_queue.good.arn
  function_name    = aws_lambda_function.fn["arv-good"].arn
}

# Worker fails every message; maxReceiveCount 1 moves them to a DLQ that has no alarm.
resource "aws_sqs_queue" "orders_dlq" {
  name = "arv-orders-dlq"
}

resource "aws_sqs_queue" "orders" {
  name                       = "arv-orders"
  visibility_timeout_seconds = 30
  redrive_policy             = jsonencode({ deadLetterTargetArn = aws_sqs_queue.orders_dlq.arn, maxReceiveCount = 1 })
}

resource "aws_lambda_event_source_mapping" "orders" {
  event_source_arn = aws_sqs_queue.orders.arn
  function_name    = aws_lambda_function.fn["arv-worker"].arn
}

resource "aws_sqs_queue" "no_dlq" {
  name = "arv-no-dlq"
}

resource "aws_sqs_queue" "idle" {
  name = "arv-idle-queue"
}

# Stack membership: CloudFormation tags the queue with aws:cloudformation:stack-name.
resource "aws_cloudformation_stack" "owned" {
  name = "arv-stack"
  template_body = jsonencode({
    Resources = { Queue = { Type = "AWS::SQS::Queue", Properties = { QueueName = "arv-stack-queue" } } }
  })
}

# Buckets
resource "aws_s3_bucket" "no_lifecycle" {
  bucket        = "arv-no-lifecycle-${data.aws_caller_identity.current.account_id}"
  force_destroy = true
}

resource "aws_s3_bucket_versioning" "no_lifecycle" {
  bucket = aws_s3_bucket.no_lifecycle.id
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket" "good" {
  bucket        = "arv-good-${data.aws_caller_identity.current.account_id}"
  force_destroy = true
}

resource "aws_s3_bucket_versioning" "good" {
  bucket = aws_s3_bucket.good.id
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_lifecycle_configuration" "good" {
  bucket = aws_s3_bucket.good.id
  rule {
    id     = "expire-noncurrent"
    status = "Enabled"
    filter {}
    noncurrent_version_expiration {
      noncurrent_days = 30
    }
    abort_incomplete_multipart_upload {
      days_after_initiation = 7
    }
  }
}

# ECS: one cluster without Container Insights and an unalarmed service; one done right.
data "aws_vpc" "default" {
  default = true
}

data "aws_subnets" "default" {
  filter {
    name   = "vpc-id"
    values = [data.aws_vpc.default.id]
  }
}

resource "aws_ecs_cluster" "plain" {
  name = "arv-plain"
  setting {
    name  = "containerInsights"
    value = "disabled"
  }
}

resource "aws_ecs_cluster" "good" {
  name = "arv-good"
  setting {
    name  = "containerInsights"
    value = "enabled"
  }
}

resource "aws_ecs_task_definition" "sleep" {
  family                   = "arv-sleep"
  requires_compatibilities = ["FARGATE"]
  network_mode             = "awsvpc"
  cpu                      = 256
  memory                   = 512
  container_definitions = jsonencode([{
    name      = "sleep"
    image     = "public.ecr.aws/docker/library/busybox:stable"
    command   = ["sh", "-c", "while true; do sleep 3600; done"]
    essential = true
  }])
}

# The good service logs through awslogs; the plain one (above) has no log driver.
resource "aws_iam_role" "task_execution" {
  name = "arv-task-execution"
  assume_role_policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "sts:AssumeRole", Principal = { Service = "ecs-tasks.amazonaws.com" } }]
  })
}

resource "aws_iam_role_policy_attachment" "task_execution" {
  role       = aws_iam_role.task_execution.name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AmazonECSTaskExecutionRolePolicy"
}

resource "aws_cloudwatch_log_group" "good_svc" {
  name              = "/ecs/arv-good-svc"
  retention_in_days = 14
}

resource "aws_ecs_task_definition" "logged" {
  family                   = "arv-sleep-logged"
  requires_compatibilities = ["FARGATE"]
  network_mode             = "awsvpc"
  cpu                      = 256
  memory                   = 512
  execution_role_arn       = aws_iam_role.task_execution.arn
  container_definitions = jsonencode([{
    name      = "sleep"
    image     = "public.ecr.aws/docker/library/busybox:stable"
    command   = ["sh", "-c", "while true; do sleep 3600; done"]
    essential = true
    logConfiguration = {
      logDriver = "awslogs"
      options   = { awslogs-group = aws_cloudwatch_log_group.good_svc.name, awslogs-region = var.region, awslogs-stream-prefix = "sleep" }
    }
  }])
}

resource "aws_ecs_service" "svc" {
  for_each        = { plain = aws_ecs_cluster.plain.id, good = aws_ecs_cluster.good.id }
  name            = "arv-${each.key}-svc"
  cluster         = each.value
  task_definition = each.key == "good" ? aws_ecs_task_definition.logged.arn : aws_ecs_task_definition.sleep.arn
  desired_count   = 1
  launch_type     = "FARGATE"
  network_configuration {
    subnets          = data.aws_subnets.default.ids
    assign_public_ip = true
  }
}

resource "aws_cloudwatch_metric_alarm" "good_svc" {
  alarm_name          = "arv-good-svc-cpu"
  namespace           = "AWS/ECS"
  metric_name         = "CPUUtilization"
  dimensions          = { ClusterName = aws_ecs_cluster.good.name, ServiceName = aws_ecs_service.svc["good"].name }
  statistic           = "Average"
  period              = 300
  evaluation_periods  = 2
  threshold           = 90
  comparison_operator = "GreaterThanThreshold"
  alarm_actions       = [aws_sns_topic.alerts.arn]
}

# A role shaped like the client's read-only user: ReadOnlyAccess minus what the client is denied.
resource "aws_iam_role" "client_shaped" {
  name = "arv-client-shaped"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "sts:AssumeRole",
    Principal = { AWS = "arn:aws:iam::${data.aws_caller_identity.current.account_id}:root" } }]
  })
}

resource "aws_iam_role_policy_attachment" "client_shaped" {
  role       = aws_iam_role.client_shaped.name
  policy_arn = "arn:aws:iam::aws:policy/ReadOnlyAccess"
}

resource "aws_iam_role_policy" "client_shaped_deny" {
  role = aws_iam_role.client_shaped.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect = "Deny"
      Action = [
        "sns:ListSubscriptions", "sns:ListSubscriptionsByTopic", "sns:GetTopicAttributes", "sns:GetSubscriptionAttributes",
        "cloudformation:*", "apigateway:GET", "dynamodb:*", "cloudtrail:DescribeTrails", "config:*",
        "securityhub:*", "compute-optimizer:*", "health:*", "ce:*", "iam:*",
      ]
      Resource = "*"
    }]
  })
}

output "client_shaped_role_arn" {
  value = aws_iam_role.client_shaped.arn
}

# Load balancers: one with no listener and no traffic (idle), one whose only target group is empty (requests get 503).
variable "my_ip" {
  type        = string
  description = "Public IP allowed to send the test requests, as a.b.c.d"
}

resource "aws_security_group" "lb" {
  name   = "arv-lb"
  vpc_id = data.aws_vpc.default.id
  ingress {
    from_port   = 80
    to_port     = 80
    protocol    = "tcp"
    cidr_blocks = ["${var.my_ip}/32"]
  }
}

resource "aws_lb" "lb" {
  for_each        = toset(["arv-lb-idle", "arv-lb-empty"])
  name            = each.key
  subnets         = data.aws_subnets.default.ids
  security_groups = [aws_security_group.lb.id]
}

resource "aws_lb_target_group" "empty" {
  name     = "arv-empty"
  port     = 80
  protocol = "HTTP"
  vpc_id   = data.aws_vpc.default.id
}

resource "aws_lb_listener" "empty" {
  load_balancer_arn = aws_lb.lb["arv-lb-empty"].arn
  port              = 80
  protocol          = "HTTP"
  default_action {
    type             = "forward"
    target_group_arn = aws_lb_target_group.empty.arn
  }
}

output "empty_lb_dns" {
  value = aws_lb.lb["arv-lb-empty"].dns_name
}

# Paid for, used by nothing.
resource "aws_ebs_volume" "idle" {
  availability_zone = "${var.region}a"
  size              = 1
  type              = "gp3"
  tags              = { Name = "arv-idle-volume" }
}

resource "aws_eip" "idle" {
  domain = "vpc"
  tags   = { Name = "arv-idle-eip" }
}

# A product, "arv-desk", that a team would name in words: what --find and --scope must recover.
# Tagged Project=arv-desk: the function, its queue, a DynamoDB table (tagged, not reviewed) and a stack's queue.
# Linked but untagged: the queue's DLQ and the function's log group (TAG_MISSING). Named like it but unlinked: arv-desk-legacy.
resource "aws_cloudwatch_log_group" "desk" {
  name = "/aws/lambda/arv-desk-api"
}

resource "aws_lambda_function" "desk" {
  function_name    = "arv-desk-api"
  role             = aws_iam_role.fn.arn
  handler          = "ok.handler"
  runtime          = "python3.13"
  filename         = data.archive_file.code.output_path
  source_code_hash = data.archive_file.code.output_base64sha256
  timeout          = 10
  tags             = { Project = "arv-desk" }
  depends_on       = [aws_cloudwatch_log_group.desk, aws_iam_role_policy_attachment.fn]
}

resource "aws_sqs_queue" "desk_dlq" {
  name = "arv-desk-jobs-dlq"
}

resource "aws_sqs_queue" "desk" {
  name           = "arv-desk-jobs"
  redrive_policy = jsonencode({ deadLetterTargetArn = aws_sqs_queue.desk_dlq.arn, maxReceiveCount = 3 })
  tags           = { Project = "arv-desk" }
}

resource "aws_lambda_event_source_mapping" "desk" {
  event_source_arn = aws_sqs_queue.desk.arn
  function_name    = aws_lambda_function.desk.arn
}

resource "aws_dynamodb_table" "desk" {
  name         = "arv-desk-sessions"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "id"
  attribute {
    name = "id"
    type = "S"
  }
  tags = { Project = "arv-desk" }
}

resource "aws_cloudformation_stack" "desk" {
  name = "arv-desk-stack"
  tags = { Project = "arv-desk" }
  template_body = jsonencode({
    Resources = { Queue = { Type = "AWS::SQS::Queue", Properties = { QueueName = "arv-desk-stack-queue" } } }
  })
}

resource "aws_sqs_queue" "desk_legacy" {
  name = "arv-desk-legacy"
}

# EventBridge: a rule whose every delivery is refused (no invoke permission, no retries), with no alarm and no
# dead-letter queue; and a rule done right (permission, dead-letter queue, alarm on FailedInvocations).
# Both target arv-good, whose on-failure destination keeps it free of async findings.
resource "aws_cloudwatch_event_rule" "refused" {
  name                = "arv-events-refused"
  schedule_expression = "rate(1 minute)"
}

resource "aws_cloudwatch_event_target" "refused" {
  rule = aws_cloudwatch_event_rule.refused.name
  arn  = aws_lambda_function.fn["arv-good"].arn
  retry_policy {
    maximum_retry_attempts       = 0
    maximum_event_age_in_seconds = 60
  }
}

resource "aws_cloudwatch_event_rule" "good" {
  name                = "arv-events-good"
  schedule_expression = "rate(5 minutes)"
}

resource "aws_cloudwatch_event_target" "good" {
  rule = aws_cloudwatch_event_rule.good.name
  arn  = aws_lambda_function.fn["arv-good"].arn
  dead_letter_config {
    arn = aws_sqs_queue.good_dlq.arn
  }
}

resource "aws_lambda_permission" "events_good" {
  statement_id  = "events-good"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.fn["arv-good"].function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.good.arn
}

resource "aws_cloudwatch_metric_alarm" "events_good" {
  alarm_name          = "arv-events-good-failed"
  namespace           = "AWS/Events"
  metric_name         = "FailedInvocations"
  dimensions          = { RuleName = aws_cloudwatch_event_rule.good.name }
  statistic           = "Sum"
  period              = 300
  evaluation_periods  = 1
  threshold           = 1
  comparison_operator = "GreaterThanOrEqualToThreshold"
  treat_missing_data  = "notBreaching"
  alarm_actions       = [aws_sns_topic.alerts.arn]
}


# Step Functions: a state machine whose executions fail with no alarm, and one whose alarm has no action of its own
# but is the child of a composite alarm that notifies arv-alerts (the route goes through the composite).
resource "aws_iam_role" "states" {
  name = "arv-fixture-states"
  assume_role_policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "sts:AssumeRole", Principal = { Service = "states.amazonaws.com" } }]
  })
}

resource "aws_sfn_state_machine" "flow" {
  for_each = {
    "arv-flow-failing" = { StartAt = "Boom", States = { Boom = { Type = "Fail", Error = "Planted", Cause = "fixture" } } }
    "arv-flow-good"    = { StartAt = "Done", States = { Done = { Type = "Pass", End = true } } }
  }
  name       = each.key
  role_arn   = aws_iam_role.states.arn
  definition = jsonencode(each.value)
}

resource "aws_cloudwatch_metric_alarm" "flow_good" {
  alarm_name          = "arv-flow-good-failed"
  namespace           = "AWS/States"
  metric_name         = "ExecutionsFailed"
  dimensions          = { StateMachineArn = aws_sfn_state_machine.flow["arv-flow-good"].arn }
  statistic           = "Sum"
  period              = 300
  evaluation_periods  = 1
  threshold           = 1
  comparison_operator = "GreaterThanOrEqualToThreshold"
  treat_missing_data  = "notBreaching"
}

resource "aws_cloudwatch_composite_alarm" "flow_good" {
  alarm_name    = "arv-flow-good-composite"
  alarm_rule    = "ALARM(\"${aws_cloudwatch_metric_alarm.flow_good.alarm_name}\")"
  alarm_actions = [aws_sns_topic.alerts.arn]
}

# HTTP API whose only route integrates arv-good without permission to invoke it: every request gets a 500.
resource "aws_apigatewayv2_api" "failing" {
  name          = "arv-http-api"
  protocol_type = "HTTP"
}

resource "aws_apigatewayv2_integration" "failing" {
  api_id                 = aws_apigatewayv2_api.failing.id
  integration_type       = "AWS_PROXY"
  integration_uri        = aws_lambda_function.fn["arv-good"].arn
  payload_format_version = "2.0"
}

resource "aws_apigatewayv2_route" "failing" {
  api_id    = aws_apigatewayv2_api.failing.id
  route_key = "GET /"
  target    = "integrations/${aws_apigatewayv2_integration.failing.id}"
}

resource "aws_apigatewayv2_stage" "failing" {
  api_id      = aws_apigatewayv2_api.failing.id
  name        = "$default"
  auto_deploy = true
}

output "http_api_url" {
  value = aws_apigatewayv2_stage.failing.invoke_url
}

# REST API answering 200 from a mock. Its 5XXError alarm has no action: an EventBridge rule on alarm state changes
# takes it to a log group, as PagerDuty or Chatbot integrations do. The rule has a DLQ and its own alarm.
resource "aws_api_gateway_rest_api" "good" {
  name = "arv-rest-api"
  endpoint_configuration {
    types = ["REGIONAL"]
  }
}

resource "aws_api_gateway_method" "good" {
  rest_api_id   = aws_api_gateway_rest_api.good.id
  resource_id   = aws_api_gateway_rest_api.good.root_resource_id
  http_method   = "GET"
  authorization = "NONE"
}

resource "aws_api_gateway_integration" "good" {
  rest_api_id       = aws_api_gateway_rest_api.good.id
  resource_id       = aws_api_gateway_rest_api.good.root_resource_id
  http_method       = aws_api_gateway_method.good.http_method
  type              = "MOCK"
  request_templates = { "application/json" = "{\"statusCode\": 200}" }
}

resource "aws_api_gateway_method_response" "good" {
  rest_api_id = aws_api_gateway_rest_api.good.id
  resource_id = aws_api_gateway_rest_api.good.root_resource_id
  http_method = aws_api_gateway_method.good.http_method
  status_code = "200"
}

resource "aws_api_gateway_integration_response" "good" {
  rest_api_id = aws_api_gateway_rest_api.good.id
  resource_id = aws_api_gateway_rest_api.good.root_resource_id
  http_method = aws_api_gateway_method.good.http_method
  status_code = aws_api_gateway_method_response.good.status_code
  depends_on  = [aws_api_gateway_integration.good]
}

resource "aws_api_gateway_deployment" "good" {
  rest_api_id = aws_api_gateway_rest_api.good.id
  depends_on  = [aws_api_gateway_integration_response.good]
}

resource "aws_api_gateway_stage" "good" {
  rest_api_id   = aws_api_gateway_rest_api.good.id
  deployment_id = aws_api_gateway_deployment.good.id
  stage_name    = "prod"
}

output "rest_api_url" {
  value = aws_api_gateway_stage.good.invoke_url
}

resource "aws_cloudwatch_metric_alarm" "rest_good" {
  alarm_name          = "arv-rest-api-5xx"
  namespace           = "AWS/ApiGateway"
  metric_name         = "5XXError"
  dimensions          = { ApiName = aws_api_gateway_rest_api.good.name }
  statistic           = "Sum"
  period              = 300
  evaluation_periods  = 1
  threshold           = 1
  comparison_operator = "GreaterThanOrEqualToThreshold"
  treat_missing_data  = "notBreaching"
}

resource "aws_cloudwatch_log_group" "pager" {
  name              = "/aws/events/arv-pager"
  retention_in_days = 1
}

resource "aws_cloudwatch_log_resource_policy" "pager" {
  policy_name = "arv-pager"
  policy_document = jsonencode({
    Version = "2012-10-17"
    Statement = [{ Effect = "Allow", Principal = { Service = ["events.amazonaws.com", "delivery.logs.amazonaws.com"] },
    Action = ["logs:CreateLogStream", "logs:PutLogEvents"], Resource = "${aws_cloudwatch_log_group.pager.arn}:*" }]
  })
}

resource "aws_cloudwatch_event_rule" "alarm_router" {
  name = "arv-alarm-router"
  event_pattern = jsonencode({
    source        = ["aws.cloudwatch"]
    "detail-type" = ["CloudWatch Alarm State Change"]
    detail        = { alarmName = [{ prefix = "arv-rest-api-" }] }
  })
}

resource "aws_cloudwatch_event_target" "alarm_router" {
  rule = aws_cloudwatch_event_rule.alarm_router.name
  arn  = aws_cloudwatch_log_group.pager.arn
  dead_letter_config {
    arn = aws_sqs_queue.good_dlq.arn
  }
}

resource "aws_cloudwatch_metric_alarm" "alarm_router" {
  alarm_name          = "arv-alarm-router-failed"
  namespace           = "AWS/Events"
  metric_name         = "FailedInvocations"
  dimensions          = { RuleName = aws_cloudwatch_event_rule.alarm_router.name }
  statistic           = "Sum"
  period              = 300
  evaluation_periods  = 1
  threshold           = 1
  comparison_operator = "GreaterThanOrEqualToThreshold"
  treat_missing_data  = "notBreaching"
  alarm_actions       = [aws_sns_topic.alerts.arn]
}

# DynamoDB stream into arv-failing with the defaults: unlimited retries, no record age limit, no on-failure
# destination. The one record put by the README blocks its shard until it expires.
resource "aws_iam_role_policy_attachment" "fn_streams" {
  role       = aws_iam_role.fn.name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AWSLambdaDynamoDBExecutionRole"
}

resource "aws_dynamodb_table" "stream" {
  name             = "arv-stream-src"
  billing_mode     = "PAY_PER_REQUEST"
  hash_key         = "id"
  stream_enabled   = true
  stream_view_type = "NEW_IMAGE"
  attribute {
    name = "id"
    type = "S"
  }
}

resource "aws_lambda_event_source_mapping" "stream" {
  event_source_arn  = aws_dynamodb_table.stream.stream_arn
  function_name     = aws_lambda_function.fn["arv-failing"].arn
  starting_position = "LATEST"
  depends_on        = [aws_iam_role_policy_attachment.fn_streams]
}
