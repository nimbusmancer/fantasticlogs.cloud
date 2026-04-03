---
title: AddRoleToInstanceProfile
description: Adds an IAM role to an EC2 instance profile, enabling EC2 instances to assume that
  role and access AWS services.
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

Adds an IAM role to an EC2 instance profile, enabling EC2 instances to assume that role and access AWS services.

### Security Context

- Using valid cloud accounts allows adversaries to blend in with legitimate activity while accessing sensitive resources.
- Abusing elevation control mechanisms allows adversaries to bypass intended access restrictions and operate with higher privileges.

### Log Source

CloudTrail

### Sample Event
