---
title: PutBucketPublicAccessBlock
description: Modifies S3 bucket public access block settings, potentially disabling protections to allow
  public data exposure.
tactics:
  - defense-evasion
techniques:
  - T1562
csp: AWS
service: AWS - S3
tags: ["AWS", "S3"]
---

### Event

Modifies S3 bucket public access block settings, potentially disabling protections to allow public data exposure.

### Security Context

- Disabling public access block settings removes the guardrails that prevent S3 buckets from being made public, enabling data exposure through subsequent ACL or policy changes.
- This is a prerequisite step in many data exfiltration chains — adversaries first remove the public access block, then modify bucket policies or ACLs to expose sensitive data.

### Log Source

CloudTrail

### Sample Event
