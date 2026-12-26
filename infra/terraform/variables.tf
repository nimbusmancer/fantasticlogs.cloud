variable "aws_region" {
  description = "Primary AWS region for TheCloud.Events (us-east-1 required for CloudFront ACM certs)."
  type        = string
  default     = "us-east-1"
}

variable "domain_name" {
  description = "Apex domain name for the static catalog site."
  type        = string
  default     = "thecloud.events"
}

variable "github_repo" {
  description = "GitHub repository (owner/repo) allowed to assume the CI deploy role via OIDC."
  type        = string
  default     = "nimbusmancer/fantasticlogs.cloud"
}

variable "github_branch" {
  description = "Git branch allowed to deploy production builds via GitHub Actions."
  type        = string
  default     = "main"
}

variable "github_oidc_sub" {
  description = "Exact GitHub Actions OIDC sub claim (including immutable owner/repo IDs) allowed to assume the deploy role."
  type        = string
  default     = "repo:nimbusmancer@69069150/fantasticlogs.cloud@1059095250:ref:refs/heads/main"
}

variable "monthly_budget_usd" {
  description = "Monthly AWS cost budget limit (USD) for the account."
  type        = string
  default     = "5"
}

variable "budget_alert_email" {
  description = "Email address for AWS Budget alerts (supply via untracked terraform.tfvars or TF_VAR_budget_alert_email)."
  type        = string
  sensitive   = true
}
