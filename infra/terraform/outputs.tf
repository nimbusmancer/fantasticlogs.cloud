output "site_bucket_name" {
  description = "S3 bucket storing the built static site."
  value       = aws_s3_bucket.site.bucket
}

output "cloudfront_distribution_id" {
  description = "CloudFront distribution ID for cache invalidation."
  value       = aws_cloudfront_distribution.site.id
}

output "cloudfront_domain_name" {
  description = "CloudFront distribution domain name."
  value       = aws_cloudfront_distribution.site.domain_name
}

output "route53_zone_id" {
  description = "Route 53 hosted zone ID for thecloud.events."
  value       = aws_route53_zone.site.zone_id
}

output "acm_certificate_arn" {
  description = "ACM TLS certificate ARN attached to CloudFront."
  value       = aws_acm_certificate.site.arn
}

output "github_deploy_role_arn" {
  description = "IAM role ARN assumed by GitHub Actions via OIDC on pushes to main."
  value       = aws_iam_role.github_deploy.arn
}

output "visitor_counter_endpoint" {
  description = "Public HTTP API endpoint for reading (GET) and incrementing (POST) the visitor counter."
  value       = "${aws_apigatewayv2_api.visitor_counter.api_endpoint}/visits"
}


