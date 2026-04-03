---
title: DeleteVolume
description: Permanently deletes an EBS volume; the volume must be detached from any instance before
  deletion.
tactics:
  - impact
techniques:
  - T1485
csp: AWS
service: AWS - EC2
tags: ["AWS", "EC2"]
---

### Event

Permanently deletes an EBS volume; the volume must be detached from any instance before deletion.

### Security Context

- Destructive deletion of cloud resources can cause significant operational disruption, data loss, and extended recovery times.

### Log Source

CloudTrail

### Sample Event
