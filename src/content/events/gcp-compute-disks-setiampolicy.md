---
title: compute.disks.setIamPolicy
description: Sets the IAM policy on a Compute Engine persistent disk, controlling which principals
  have access to it.
tactics:
  - privilege-escalation
  - persistence
techniques:
  - T1098
csp: GCP
service: GCP - Compute Engine
tags: ["GCP", "Compute Engine"]
---

### Event

Sets the IAM policy on a Compute Engine persistent disk, controlling which principals have access to it.

### Security Context

- Adversaries attach overly permissive policies to maintain persistent, elevated access even after initial credentials are rotated.

### Log Source

Cloud Audit Logs

### Sample Event
