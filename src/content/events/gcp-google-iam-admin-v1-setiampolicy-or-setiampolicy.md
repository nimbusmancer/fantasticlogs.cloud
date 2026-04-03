---
title: google.iam.admin.v1.SetIAMPolicy or SetIAMPolicy
description: Replaces the complete IAM policy for a GCP resource, controlling access for all principals.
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

Replaces the complete IAM policy for a GCP resource, controlling access for all principals.

### Security Context

- Adversaries attach overly permissive policies to maintain persistent, elevated access even after initial credentials are rotated.
- Abusing elevation control mechanisms allows adversaries to bypass intended access restrictions and operate with higher privileges.

### Log Source

Cloud Audit Logs

### Sample Event
