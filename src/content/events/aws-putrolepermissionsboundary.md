---
title: PutRolePermissionsBoundary
description: Sets a permissions boundary on an IAM role, capping the maximum permissions the role
  can be granted.
tactics:
  - defense-evasion
techniques:
  - T1562
csp: AWS
service: AWS - IAM
tags: ["AWS", "IAM"]
---

### Event

Sets a permissions boundary on an IAM role, capping the maximum permissions the role can be granted.

### Security Context

- Impairing defenses allows adversaries to operate freely by removing security controls that would otherwise detect or block their activity.

### Log Source

CloudTrail

### Sample Event
