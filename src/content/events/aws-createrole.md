---
title: CreateRole
description: Creates a new IAM role with a trust policy that defines which principals are permitted
  to assume it.
tactics:
  - persistence
  - privilege-escalation
techniques:
  - T1098
  - T1136.003
csp: AWS
service: AWS - IAM
tags: ["AWS", "IAM"]
---

### Event

Creates a new IAM role with a trust policy that defines which principals are permitted to assume it.

### Security Context

- Adversaries attach overly permissive policies to maintain persistent, elevated access even after initial credentials are rotated.
- Creating cloud accounts provides a durable backdoor that persists independently of any compromised user's credentials.

### Log Source

CloudTrail

### Sample Event
