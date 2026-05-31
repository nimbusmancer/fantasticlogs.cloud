#!/usr/bin/env bash
#
# Deploy the built site to S3 + invalidate CloudFront.
#
# Credentials: resolved from the standard AWS credential chain (env vars,
# ~/.aws/credentials, SSO, instance role). DO NOT hardcode access keys here —
# this file is committed to the repo. To use a named profile:
#   AWS_PROFILE=myprofile npm run deploy
#
# Config can be overridden via env vars without editing this file, e.g.:
#   BUCKET=other-bucket npm run deploy
#
set -euo pipefail

# --- Config (override via env) ---
BUCKET="${BUCKET:-thecloud.events}"
REGION="${AWS_REGION:-us-east-1}"
DISTRIBUTION_ID="${DISTRIBUTION_ID:-EDZSB17LZGEDW}"
DIST_DIR="dist"

# Run from the project root regardless of where the script is invoked.
cd "$(dirname "$0")/.."

# --- Preflight: confirm CLI + credentials before touching anything ---
if ! command -v aws >/dev/null 2>&1; then
  echo "error: aws CLI not found on PATH." >&2
  exit 1
fi
if ! aws sts get-caller-identity >/dev/null 2>&1; then
  echo "error: no working AWS credentials (try 'aws configure' or 'aws sso login'," >&2
  echo "       or set AWS_PROFILE=<profile> before running)." >&2
  exit 1
fi

echo "==> Building site..."
npm run build

# Two-pass sync so fingerprinted assets get a 1-year immutable cache while
# everything else (HTML, sitemap, robots, pagefind, etc.) stays short-lived.
echo "==> Syncing fingerprinted assets (_astro/, immutable)..."
aws s3 sync "$DIST_DIR" "s3://$BUCKET" \
  --region "$REGION" \
  --delete \
  --exclude "*" --include "_astro/*" \
  --cache-control "public,max-age=31536000,immutable"

echo "==> Syncing pages + everything else (short cache)..."
aws s3 sync "$DIST_DIR" "s3://$BUCKET" \
  --region "$REGION" \
  --delete \
  --exclude "_astro/*" \
  --cache-control "public,max-age=300"

echo "==> Invalidating CloudFront ($DISTRIBUTION_ID)..."
aws cloudfront create-invalidation \
  --distribution-id "$DISTRIBUTION_ID" \
  --paths "/*" \
  --query 'Invalidation.{Id:Id,Status:Status}' \
  --output table

echo "==> Done. https://thecloud.events/"
