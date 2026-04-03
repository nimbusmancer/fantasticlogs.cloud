---
title: ScheduleKeyDeletion
description: Schedules a KMS customer managed key for deletion after a waiting period (7-30 days),
  after which encrypted data is unrecoverable.
tactics:
  - impact
  - defense-evasion
techniques:
  - T1485
  - T1562
csp: AWS
service: AWS - KMS
tags: ["AWS", "KMS"]
---

### Event

Schedules a KMS customer managed key for deletion after a waiting period (7-30 days), after which encrypted data is unrecoverable.

### Security Context

- Impairing defenses allows adversaries to operate freely by removing security controls that would otherwise detect or block their activity.
- Destructive deletion of cloud resources can cause significant operational disruption, data loss, and extended recovery times.

### Log Source

CloudTrail

### Sample Event
