---
title: DetachRolePolicy
description: Detaches a managed IAM policy from a role, removing those permissions from the role's
  effective policy.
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

Detaches a managed IAM policy from a role, removing those permissions from the role's effective policy.

### Security Context

- Impairing defenses allows adversaries to operate freely by removing security controls that would otherwise detect or block their activity.
- Abusing elevation control mechanisms allows adversaries to bypass intended access restrictions and operate with higher privileges.

### Log Source

CloudTrail

### Sample Event
