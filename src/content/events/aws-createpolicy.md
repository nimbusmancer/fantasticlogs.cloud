---
title: CreatePolicy
description: Creates a new managed IAM policy that can be attached to users, groups, or roles to
  define permissions.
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

Creates a new managed IAM policy that can be attached to users, groups, or roles to define permissions.

### Security Context

- Adversaries attach overly permissive policies to maintain persistent, elevated access even after initial credentials are rotated.

### Log Source

CloudTrail

### Sample Event
