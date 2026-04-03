---
title: PutUserPolicy
description: Creates or updates an inline policy embedded directly in an IAM user.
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

Creates or updates an inline policy embedded directly in an IAM user.

### Security Context

- Adversaries attach overly permissive policies to maintain persistent, elevated access even after initial credentials are rotated.

### Log Source

CloudTrail

### Sample Event
