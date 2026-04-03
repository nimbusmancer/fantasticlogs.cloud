---
title: PutBucketLifecycle
description: Sets lifecycle configuration on an S3 bucket to automate object transitions or expiration
  over time.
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

Sets lifecycle configuration on an S3 bucket to automate object transitions or expiration over time.

### Security Context

- Impairing defenses allows adversaries to operate freely by removing security controls that would otherwise detect or block their activity.
- Destructive deletion of cloud resources can cause significant operational disruption, data loss, and extended recovery times.

### Log Source

CloudTrail

### Sample Event
