---
title: DeleteLoginProfile
description: Removes an IAM user's console password, preventing them from signing in to the AWS
  Management Console.
tactics:
  - impact
  - defense-evasion
techniques:
  - T1531
  - T1562
csp: AWS
service: AWS - IAM
tags: ["AWS", "IAM"]
---

### Event

Removes an IAM user's console password, preventing them from signing in to the AWS Management Console.

### Security Context

- Impairing defenses allows adversaries to operate freely by removing security controls that would otherwise detect or block their activity.
- Resource destruction eliminates data and services that may be difficult or impossible to recover, especially without adequate backups.

### Log Source

CloudTrail

### Sample Event
