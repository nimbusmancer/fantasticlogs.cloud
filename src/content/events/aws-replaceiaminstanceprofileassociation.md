---
title: ReplaceIamInstanceProfileAssociation
description: Replaces the IAM instance profile associated with a running EC2 instance with a different
  one.
tactics:
  - privilege-escalation
  - persistence
techniques:
  - T1548
  - T1078.004
csp: AWS
service: AWS - EC2
tags: ["AWS", "EC2"]
---

### Event

Replaces the IAM instance profile associated with a running EC2 instance with a different one.

### Security Context

- Using valid cloud accounts allows adversaries to blend in with legitimate activity while accessing sensitive resources.
- Abusing elevation control mechanisms allows adversaries to bypass intended access restrictions and operate with higher privileges.

### Log Source

CloudTrail

### Sample Event
