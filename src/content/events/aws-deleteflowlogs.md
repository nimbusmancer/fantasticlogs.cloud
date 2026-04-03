---
title: DeleteFlowLogs
description: Deletes VPC Flow Log configurations, stopping the capture of network traffic metadata
  for the specified resources.
tactics:
  - defense-evasion
techniques:
  - T1562
csp: AWS
service: AWS - EC2
tags: ["AWS", "EC2"]
---

### Event

Deletes VPC Flow Log configurations, stopping the capture of network traffic metadata for the specified resources.

### Security Context

- Impairing defenses allows adversaries to operate freely by removing security controls that would otherwise detect or block their activity.
- Modifications to logging and monitoring infrastructure can create blind spots that allow adversary activity to go undetected.

### Log Source

CloudTrail

### Sample Event
