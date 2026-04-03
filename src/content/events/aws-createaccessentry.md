---
title: CreateAccessEntry
description: Creates an access entry for an EKS cluster, granting an IAM principal Kubernetes API
  access via EKS access management.
tactics:
  - persistence
  - privilege-escalation
techniques:
  - T1136.003
  - T1098
csp: AWS
service: AWS - EKS
tags: ["AWS", "EKS"]
---

### Event

Creates an access entry for an EKS cluster, granting an IAM principal Kubernetes API access via EKS access management.

### Security Context

- Account manipulation is a primary persistence technique, allowing adversaries to maintain access through modified permissions or credentials.
- Creating cloud accounts provides a durable backdoor that persists independently of any compromised user's credentials.

### Log Source

CloudTrail

### Sample Event
