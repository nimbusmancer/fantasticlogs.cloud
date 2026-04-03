---
title: DeleteDBCluster
description: Permanently deletes an Aurora DB cluster and optionally its automated backups.
tactics:
  - impact
techniques:
  - T1485
csp: AWS
service: AWS - RDS
tags: ["AWS", "RDS"]
---

### Event

Permanently deletes an Aurora DB cluster and optionally its automated backups.

### Security Context

- Destructive deletion of cloud resources can cause significant operational disruption, data loss, and extended recovery times.

### Log Source

CloudTrail

### Sample Event
