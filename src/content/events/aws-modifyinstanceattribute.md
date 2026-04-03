---
title: ModifyInstanceAttribute
description: Modifies a specific attribute of an EC2 instance, such as its instance type, user data, or security groups.
tactics:
  - defense-evasion
  - execution
techniques:
  - T1562
  - T1059
csp: AWS
service: AWS - EC2
tags: ["AWS", "EC2"]
---

### Event

Modifies a specific attribute of an EC2 instance, such as its instance type, user data, or security groups.

### Security Context

- Command execution capabilities can be leveraged by adversaries to run arbitrary scripts and tools within the cloud environment.
- Impairing defenses allows adversaries to operate freely by removing security controls that would otherwise detect or block their activity.

### Log Source

CloudTrail

### Sample Event
