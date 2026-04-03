---
title: CreateRole
description: Creates a custom IAM role in GCP with a specified set of granular permissions.
tactics:
  - privilege-escalation
  - persistence
techniques:
  - T1098
csp: GCP
service: GCP - IAM
tags: ["GCP", "IAM"]
---

### Event

Creates a custom IAM role in GCP with a specified set of granular permissions.

### Security Context

- Account manipulation is a primary persistence technique, allowing adversaries to maintain access through modified permissions or credentials.

### Log Source

Cloud Audit Logs

### Sample Event
