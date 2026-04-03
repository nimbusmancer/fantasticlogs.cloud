---
title: ChangePassword
description: Allows an IAM user to change their own AWS Management Console login password.
tactics:
  - persistence
  - impact
  - credential-access
techniques:
  - T1098
  - T1531
csp: AWS
service: AWS - IAM
tags: ["AWS", "IAM"]
---

### Event

Allows an IAM user to change their own AWS Management Console login password.

### Security Context

- Account manipulation is a primary persistence technique, allowing adversaries to maintain access through modified permissions or credentials.
- Accessing credential stores is a high-priority adversary objective that can unlock access to additional services, accounts, and environments.
- Actions that disrupt cloud services can have cascading effects on dependent systems and business operations.

### Log Source

CloudTrail

### Sample Event
