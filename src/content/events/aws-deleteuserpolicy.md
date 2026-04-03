---
title: DeleteUserPolicy
description: Deletes an inline policy embedded directly in an IAM user.
tactics:
  - defense-evasion
  - privilege-escalation
techniques:
  - T1562
  - T1548
csp: AWS
service: AWS - IAM
tags: ["AWS", "IAM"]
---

### Event

Deletes an inline policy embedded directly in an IAM user.

### Security Context

- Impairing defenses allows adversaries to operate freely by removing security controls that would otherwise detect or block their activity.
- Abusing elevation control mechanisms allows adversaries to bypass intended access restrictions and operate with higher privileges.

### Log Source

CloudTrail

### Sample Event
