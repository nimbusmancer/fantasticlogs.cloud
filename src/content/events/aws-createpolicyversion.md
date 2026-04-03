---
title: CreatePolicyVersion
description: Creates a new version of an IAM managed policy, which can optionally be set as the default
  active version.
tactics:
  - privilege-escalation
techniques:
  - T1098
csp: AWS
service: AWS - IAM
tags: ["AWS", "IAM"]
---

### Event

Creates a new version of an IAM managed policy, which can optionally be set as the default active version.

### Security Context

- Creating a new policy version with the set-as-default flag immediately applies the updated permissions to all principals attached to the policy, enabling silent privilege escalation.
- This is a well-known IAM privilege escalation path where an attacker with iam:CreatePolicyVersion can grant themselves administrative access without creating new roles or users.

### Log Source

CloudTrail

### Sample Event
