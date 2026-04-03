---
title: TerminateInstances
description: Permanently terminates one or more EC2 instances, releasing instance store data and
  associated resources.
tactics:
  - impact
  - defense-evasion
techniques:
  - T1485
  - T1562
csp: AWS
service: AWS - EC2
tags: ["AWS", "EC2"]
---

### Event

Permanently terminates one or more EC2 instances, releasing instance store data and associated resources.

### Security Context

- Impairing defenses allows adversaries to operate freely by removing security controls that would otherwise detect or block their activity.
- Destructive deletion of cloud resources can cause significant operational disruption, data loss, and extended recovery times.

### Log Source

CloudTrail

### Sample Event
