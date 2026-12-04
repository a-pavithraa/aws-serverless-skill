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
      options = { awslogs-group = aws_cloudwatch_log_group.good_svc.name, awslogs-region = var.region, awslogs-stream-prefix = "sleep" }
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
