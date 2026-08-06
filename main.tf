provider "aws" {
  region = "us-east-1"
}

# --- Identity Provider (Cognito) ---
resource "aws_cognito_user_pool" "pool" {
  name = "HealthDataUserPool"

  admin_create_user_config {
    allow_admin_create_user_only = false
  }
}

resource "aws_cognito_user_pool_client" "client" {
  name         = "HealthDataClient"
  user_pool_id = aws_cognito_user_pool.pool.id

  generate_secret = false
  explicit_auth_flows = [
    "ALLOW_USER_SRP_AUTH",
    "ALLOW_REFRESH_TOKEN_AUTH",
    "ALLOW_ADMIN_USER_PASSWORD_AUTH"
  ]
  allowed_oauth_flows = ["code", "implicit"]
  allowed_oauth_scopes = [
    "health-data-api/read",
    "health-data-api/admin"
  ]
  allowed_oauth_flows_user_pool_client = true
  supported_identity_providers         = ["COGNITO"]
}

resource "aws_cognito_user_pool_domain" "main" {
  domain       = "health-data-gateway-auth"
  user_pool_id = aws_cognito_user_pool.pool.id
}

resource "aws_cognito_resource_server" "resource" {
  identifier = "health-data-api"
  name       = "Health Data API"

  scope {
    scope_name        = "read"
    scope_description = "Read-only access to health metadata"
  }

  scope {
    scope_name        = "admin"
    scope_description = "Administrative access to health metadata"
  }

  user_pool_id = aws_cognito_user_pool.pool.id
}

# --- API Gateway ---
resource "aws_api_gateway_rest_api" "api" {
  name        = "HealthDataGateway"
  description = "API Gateway for Health Data Metadata"
}

resource "aws_api_gateway_authorizer" "cognito" {
  name          = "CognitoAuthorizer"
  rest_api_id   = aws_api_gateway_rest_api.api.id
  type          = "COGNITO_USER_POOLS"
  provider_arns = [aws_cognito_user_pool.pool.arn]
}

# --- Access Logs ---
resource "aws_cloudwatch_log_group" "api_logs" {
  name              = "/aws/apigateway/HealthDataGateway-access-logs"
  retention_in_days = 30
}

# --- API Endpoints ---
# Metadata Resource (/metadata)
resource "aws_api_gateway_resource" "metadata" {
  rest_api_id = aws_api_gateway_rest_api.api.id
  parent_id   = aws_api_gateway_rest_api.api.root_resource_id
  path_part   = "metadata"
}

resource "aws_api_gateway_method" "get_metadata" {
  rest_api_id   = aws_api_gateway_rest_api.api.id
  resource_id   = aws_api_gateway_resource.metadata.id
  http_method   = "GET"
  authorization = "COGNITO_USER_POOLS"
  authorizer_id = aws_api_gateway_authorizer.cognito.id
  authorization_scopes = ["health-data-api/read"]
}

resource "aws_api_gateway_integration" "get_integration" {
  rest_api_id             = aws_api_gateway_rest_api.api.id
  resource_id             = aws_api_gateway_resource.metadata.id
  http_method             = aws_api_gateway_method.get_metadata.http_method
  integration_http_method = "POST"
  type                    = "AWS_PROXY"
  uri                     = aws_lambda_function.backend.invoke_arn
}

# Admin Metadata Resource (/metadata/admin)
resource "aws_api_gateway_resource" "metadata_admin" {
  rest_api_id = aws_api_gateway_rest_api.api.id
  parent_id   = aws_api_gateway_resource.metadata.id
  path_part   = "admin"
}

resource "aws_api_gateway_method" "post_admin" {
  rest_api_id   = aws_api_gateway_rest_api.api.id
  resource_id   = aws_api_gateway_resource.metadata_admin.id
  http_method   = "POST"
  authorization = "COGNITO_USER_POOLS"
  authorizer_id = aws_api_gateway_authorizer.cognito.id
  authorization_scopes = ["health-data-api/admin"]
}

resource "aws_api_gateway_integration" "post_integration" {
  rest_api_id             = aws_api_gateway_rest_api.api.id
  resource_id             = aws_api_gateway_resource.metadata_admin.id
  http_method             = aws_api_gateway_method.post_admin.http_method
  integration_http_method = "POST"
  type                    = "AWS_PROXY"
  uri                     = aws_lambda_function.backend.invoke_arn
}

# --- Application Backend (Lambda) ---
resource "aws_lambda_function" "backend" {
  function_name = "HealthDataBackend"
  role          = aws_iam_role.lambda_exec.arn
  handler       = "bootstrap"
  runtime       = "provided.al2"

  filename      = "dummy.zip"

  lifecycle {
    ignore_changes = [filename]
  }
}

resource "aws_iam_role" "lambda_exec" {
  name = "serverless_lambda_role"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Action = "sts:AssumeRole"
      Effect = "Allow"
      Principal = {
        Service = "lambda.amazonaws.com"
      }
    }]
  })
}

resource "aws_lambda_permission" "api_gw_get" {
  statement_id  = "AllowExecutionFromAPIGatewayGet"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.backend.function_name
  principal     = "apigateway.amazonaws.com"
  source_arn    = "${aws_api_gateway_rest_api.api.execution_arn}/*/*"
}
