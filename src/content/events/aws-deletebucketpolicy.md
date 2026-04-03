---
title: DeleteBucketPolicy
description: Removes the resource-based policy from an S3 bucket, reverting to default access controls.
tactics:
  - defense-evasion
  - collection
techniques:
  - T1562
  - T1530
csp: AWS
service: AWS - S3
tags: ["AWS", "S3"]
---

### Event

Removes the resource-based policy from an S3 bucket, reverting to default access controls.

### Security Context

- Impairing defenses allows adversaries to operate freely by removing security controls that would otherwise detect or block their activity.
- Accessing cloud storage objects can expose sensitive data including backups, configuration files, application data, and customer information.

### Log Source

CloudTrail

### Sample Event
