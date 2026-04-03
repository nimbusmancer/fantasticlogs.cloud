---
title: PutBucketAcl
description: Sets the Access Control List (ACL) for an S3 bucket, controlling access for specific
  AWS accounts or predefined groups.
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

Sets the Access Control List (ACL) for an S3 bucket, controlling access for specific AWS accounts or predefined groups.

### Security Context

- Impairing defenses allows adversaries to operate freely by removing security controls that would otherwise detect or block their activity.
- Exfiltration through cloud services allows adversaries to extract data using legitimate APIs that may not trigger network-based alerts.

### Log Source

CloudTrail

### Sample Event
