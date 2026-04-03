---
title: DeleteBucket
description: Permanently deletes an S3 bucket; the bucket must be empty before deletion can succeed.
tactics:
  - impact
  - defense-evasion
techniques:
  - T1485
  - T1562
csp: AWS
service: AWS - S3
tags: ["AWS", "S3"]
---

### Event

Permanently deletes an S3 bucket; the bucket must be empty before deletion can succeed.

### Security Context

- Impairing defenses allows adversaries to operate freely by removing security controls that would otherwise detect or block their activity.
- Destructive deletion of cloud resources can cause significant operational disruption, data loss, and extended recovery times.

### Log Source

CloudTrail

### Sample Event
