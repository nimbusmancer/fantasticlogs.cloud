---
title: add-iam-policy-binding
description: Adds an IAM policy binding to a GCP resource, granting a member (user, group, or service
  account) a specified role.
tactics:
  - privilege-escalation
  - persistence
techniques:
  - T1098
  - T1548
csp: GCP
service: GCP - IAM
tags: ["GCP", "IAM"]
---

### Event

Adds an IAM policy binding to a GCP resource, granting a member (user, group, or service account) a specified role.

### Security Context

- Adversaries attach overly permissive policies to maintain persistent, elevated access even after initial credentials are rotated.
- Abusing elevation control mechanisms allows adversaries to bypass intended access restrictions and operate with higher privileges.

### Log Source

Cloud Audit Logs

### Sample Event
