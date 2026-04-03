---
title: PutBucketPolicy
description: Applies or replaces the resource-based policy on an S3 bucket, defining who can access
  it and how.
tactics:
  - defense-evasion
  - exfiltration
techniques:
  - T1562
  - T1530
csp: AWS
service: AWS - S3
tags: ["AWS", "S3"]
---

### Event

Applies or replaces the resource-based policy on an S3 bucket, defining who can access it and how.

### Security Context

- Impairing defenses allows adversaries to operate freely by removing security controls that would otherwise detect or block their activity.
- Exfiltration through cloud services allows adversaries to extract data using legitimate APIs that may not trigger network-based alerts.

### Log Source

CloudTrail

### Sample Event
