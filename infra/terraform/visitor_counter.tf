# -----------------------------------------------------------------------------
# Serverless Visitor Counter (DynamoDB + Lambda + Throttled API Gateway HTTP API)
# -----------------------------------------------------------------------------

resource "aws_dynamodb_table" "visitor_counter" {
  name         = "thecloud-events-visitor-counter"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "pk"

  attribute {
    name = "pk"
    type = "S"
  }

  # Hard cap on throughput to protect against surprise bills from bot loops.
  on_demand_throughput {
    max_read_request_units  = 5
    max_write_request_units = 5
  }

  server_side_encryption {
    enabled = true
  }

  tags = {
    Project = var.domain_name
  }
}

resource "aws_cloudwatch_log_group" "visitor_counter" {
  name              = "/aws/lambda/thecloud-events-visitor-counter"
  retention_in_days = 14

  tags = {
    Project = var.domain_name
  }
}

data "aws_iam_policy_document" "visitor_counter_assume_role" {
  statement {
    sid     = "AllowLambdaServiceAssumeRole"
    effect  = "Allow"
    actions = ["sts:AssumeRole"]

    principals {
      type        = "Service"
      identifiers = ["lambda.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "visitor_counter" {
  name               = "thecloud-events-visitor-counter-lambda"
  description        = "Least-privilege execution role for the thecloud.events visitor counter Lambda."
  assume_role_policy = data.aws_iam_policy_document.visitor_counter_assume_role.json
}

data "aws_iam_policy_document" "visitor_counter_permissions" {
  statement {
    sid    = "CounterDynamoDBAccess"
    effect = "Allow"
    actions = [
      "dynamodb:GetItem",
      "dynamodb:UpdateItem",
    ]
    resources = [aws_dynamodb_table.visitor_counter.arn]
  }

  statement {
    sid    = "CounterCloudWatchLogs"
    effect = "Allow"
    actions = [
      "logs:CreateLogStream",
      "logs:PutLogEvents",
    ]
    resources = ["${aws_cloudwatch_log_group.visitor_counter.arn}:*"]
  }
}

resource "aws_iam_role_policy" "visitor_counter" {
  name   = "thecloud-events-visitor-counter-policy"
  role   = aws_iam_role.visitor_counter.id
  policy = data.aws_iam_policy_document.visitor_counter_permissions.json
}

data "archive_file" "visitor_counter" {
  type        = "zip"
  source_file = "${path.module}/../lambda/visitor-counter/index.mjs"
  output_path = "${path.module}/.build/visitor-counter.zip"
}

resource "aws_lambda_function" "visitor_counter" {
  function_name    = "thecloud-events-visitor-counter"
  description      = "Atomic site visitor counter for thecloud.events."
  role             = aws_iam_role.visitor_counter.arn
  runtime          = "nodejs22.x"
  architectures    = ["arm64"]
  handler          = "index.handler"
  filename         = data.archive_file.visitor_counter.output_path
  source_code_hash = data.archive_file.visitor_counter.output_base64sha256
  memory_size      = 128
  timeout          = 5

  environment {
    variables = {
      TABLE_NAME     = aws_dynamodb_table.visitor_counter.name
      ALLOWED_ORIGIN = "https://${var.domain_name}"
    }
  }

  depends_on = [
    aws_cloudwatch_log_group.visitor_counter,
    aws_iam_role_policy.visitor_counter,
  ]

  tags = {
    Project = var.domain_name
  }
}

resource "aws_apigatewayv2_api" "visitor_counter" {
  name          = "thecloud-events-visitor-counter"
  protocol_type = "HTTP"
  description   = "Rate-limited HTTP API for the thecloud.events visitor counter."

  cors_configuration {
    allow_origins = ["https://${var.domain_name}"]
    allow_methods = ["GET", "POST", "OPTIONS"]
    allow_headers = ["content-type"]
    max_age       = 86400
  }

  tags = {
    Project = var.domain_name
  }
}

resource "aws_apigatewayv2_integration" "visitor_counter" {
  api_id                 = aws_apigatewayv2_api.visitor_counter.id
  integration_type       = "AWS_PROXY"
  integration_uri        = aws_lambda_function.visitor_counter.invoke_arn
  integration_method     = "POST"
  payload_format_version = "2.0"
  timeout_milliseconds   = 5000
}

resource "aws_apigatewayv2_route" "visitor_counter_get" {
  api_id    = aws_apigatewayv2_api.visitor_counter.id
  route_key = "GET /visits"
  target    = "integrations/${aws_apigatewayv2_integration.visitor_counter.id}"
}

resource "aws_apigatewayv2_route" "visitor_counter_post" {
  api_id    = aws_apigatewayv2_api.visitor_counter.id
  route_key = "POST /visits"
  target    = "integrations/${aws_apigatewayv2_integration.visitor_counter.id}"
}

resource "aws_apigatewayv2_stage" "visitor_counter" {
  api_id      = aws_apigatewayv2_api.visitor_counter.id
  name        = "$default"
  auto_deploy = true

  default_route_settings {
    throttling_burst_limit = 10
    throttling_rate_limit  = 5
  }

  tags = {
    Project = var.domain_name
  }
}

resource "aws_lambda_permission" "visitor_counter_apigw" {
  statement_id  = "AllowExecutionFromAPIGateway"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.visitor_counter.function_name
  principal     = "apigateway.amazonaws.com"
  source_arn    = "${aws_apigatewayv2_api.visitor_counter.execution_arn}/*/*/visits"
}
