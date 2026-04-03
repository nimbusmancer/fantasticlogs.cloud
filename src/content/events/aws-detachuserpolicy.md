---
title: DetachUserPolicy
description: Detaches a managed IAM policy from an IAM user, removing those permissions from the
  user.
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

Detaches a managed IAM policy from an IAM user, removing those permissions from the user.

### Security Context

- Impairing defenses allows adversaries to operate freely by removing security controls that would otherwise detect or block their activity.
- Abusing elevation control mechanisms allows adversaries to bypass intended access restrictions and operate with higher privileges.

### Log Source

CloudTrail

### Sample Event
