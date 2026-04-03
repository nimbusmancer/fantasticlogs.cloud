---
title: UpdateAssumeRolePolicy
description: Updates the trust policy of an IAM role, changing which principals are permitted to
  assume it.
tactics:
  - persistence
  - privilege-escalation
techniques:
  - T1098
  - T1548
csp: AWS
service: AWS - IAM
tags: ["AWS", "IAM"]
---

### Event

Updates the trust policy of an IAM role, changing which principals are permitted to assume it.

### Security Context

- Adversaries attach overly permissive policies to maintain persistent, elevated access even after initial credentials are rotated.
- Abusing elevation control mechanisms allows adversaries to bypass intended access restrictions and operate with higher privileges.

### Log Source

CloudTrail

### Sample Event
