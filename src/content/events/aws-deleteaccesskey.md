---
title: DeleteAccessKey
description: Permanently deletes an IAM user's access key, revoking the associated programmatic
  access credentials.
tactics:
  - defense-evasion
  - impact
techniques:
  - T1531
  - T1562
csp: AWS
service: AWS - IAM
tags: ["AWS", "IAM"]
---

### Event

Permanently deletes an IAM user's access key, revoking the associated programmatic access credentials.

### Security Context

- Impairing defenses allows adversaries to operate freely by removing security controls that would otherwise detect or block their activity.
- Resource destruction eliminates data and services that may be difficult or impossible to recover, especially without adequate backups.

### Log Source

CloudTrail

### Sample Event
