---
title: CreateAccessKey
description: Creates a new long-term access key for an IAM user, enabling programmatic access to
  AWS services.
tactics:
  - persistence
  - credential-access
techniques:
  - T1098
  - T1098.001
csp: AWS
service: AWS - IAM
tags: ["AWS", "IAM"]
---

### Event

Creates a new long-term access key for an IAM user, enabling programmatic access to AWS services.

### Security Context

- Creating long-lived access keys or credentials provides persistent access that survives password resets and session revocations.
- Accessing credential stores is a high-priority adversary objective that can unlock access to additional services, accounts, and environments.

### Log Source

CloudTrail

### Sample Event
