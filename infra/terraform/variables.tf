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
