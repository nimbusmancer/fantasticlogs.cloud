---
title: DeleteDBInstance
description: Permanently deletes an RDS database instance, with an option to take a final snapshot
  before deletion.
tactics:
  - impact
techniques:
  - T1485
csp: AWS
service: AWS - RDS
tags: ["AWS", "RDS"]
---

### Event

Permanently deletes an RDS database instance, with an option to take a final snapshot before deletion.

### Security Context

- Destructive deletion of cloud resources can cause significant operational disruption, data loss, and extended recovery times.

### Log Source

CloudTrail

### Sample Event
