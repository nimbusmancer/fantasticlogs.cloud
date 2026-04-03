---
title: AssociateIamInstanceProfile
description: Associates an IAM instance profile with an EC2 instance, granting the instance permissions
  defined by the profile's IAM role.
tactics:
  - privilege-escalation
techniques:
  - T1098
csp: AWS
service: AWS - EC2
tags: ["AWS", "EC2"]
---

### Event

Associates an IAM instance profile with an EC2 instance, potentially attaching a high-privilege role to an attacker-controlled instance.

### Security Context

- Attaching an IAM instance profile grants the EC2 instance all permissions of the associated role, enabling an attacker with instance access to escalate privileges by associating a more powerful role.
- This technique is commonly used after gaining initial access to an EC2 instance to pivot from limited instance permissions to broader account-level access.

### Log Source

CloudTrail

### Sample Event
