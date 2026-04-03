---
title: AttachUserPolicy
description: Attaches a managed IAM policy directly to an IAM user, granting them the permissions
  defined in that policy.
tactics:
  - persistence
  - privilege-escalation
techniques:
  - T1098
csp: AWS
service: AWS - IAM
tags: ["AWS", "IAM"]
---

### Event

Attaches a managed IAM policy directly to an IAM user, granting them the permissions defined in that policy.

### Security Context

- Adversaries attach overly permissive policies to maintain persistent, elevated access even after initial credentials are rotated.

### Log Source

CloudTrail

### Sample Event
