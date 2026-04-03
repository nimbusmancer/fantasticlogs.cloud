---
title: DeleteSnapshot
description: Permanently deletes an EBS snapshot; any AMIs based on it must be deregistered first.
tactics:
  - impact
techniques:
  - T1485
csp: AWS
service: AWS - EC2
tags: ["AWS", "EC2"]
---

### Event

Permanently deletes an EBS snapshot; any AMIs based on it must be deregistered first.

### Security Context

- Destructive deletion of cloud resources can cause significant operational disruption, data loss, and extended recovery times.

### Log Source

CloudTrail

### Sample Event
