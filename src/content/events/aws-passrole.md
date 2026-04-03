---
title: PassRole
description: Allows a principal to pass an IAM role to an AWS service, granting the service permission
  to assume that role on their behalf.
tactics:
  - privilege-escalation
  - persistence
techniques:
  - T1548
  - T1078.004
csp: AWS
service: AWS - IAM
tags: ["AWS", "IAM"]
---

### Event

Allows a principal to pass an IAM role to an AWS service, granting the service permission to assume that role on their behalf.

### Security Context

- Using valid cloud accounts allows adversaries to blend in with legitimate activity while accessing sensitive resources.
- Abusing elevation control mechanisms allows adversaries to bypass intended access restrictions and operate with higher privileges.

### Log Source

CloudTrail

### Sample Event
