---
title: CreateUser
description: Creates a new IAM user in the AWS account for programmatic or console-based access.
tactics:
  - persistence
techniques:
  - T1136.003
  - T1098
csp: AWS
service: AWS - IAM
tags: ["AWS", "IAM"]
---

### Event

Creates a new IAM user in the AWS account for programmatic or console-based access.

### Security Context

- Account manipulation is a primary persistence technique, allowing adversaries to maintain access through modified permissions or credentials.
- Creating cloud accounts provides a durable backdoor that persists independently of any compromised user's credentials.

### Log Source

CloudTrail

### Sample Event
