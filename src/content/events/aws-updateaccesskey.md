---
title: UpdateAccessKey
description: Changes the status of an IAM user's access key between Active and Inactive.
tactics:
  - persistence
techniques:
  - T1098
  - T1098.001
csp: AWS
service: AWS - IAM
tags: ["AWS", "IAM"]
---

### Event

Changes the status of an IAM user's access key between Active and Inactive.

### Security Context

- Creating long-lived access keys or credentials provides persistent access that survives password resets and session revocations.

### Log Source

CloudTrail

### Sample Event
