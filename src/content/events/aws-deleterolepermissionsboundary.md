---
title: DeleteRolePermissionsBoundary
description: Removes the permissions boundary from an IAM role, potentially expanding the role's
  maximum effective permissions.
tactics:
  - privilege-escalation
  - defense-evasion
techniques:
  - T1548
  - T1562
csp: AWS
service: AWS - IAM
tags: ["AWS", "IAM"]
---

### Event

Removes the permissions boundary from an IAM role, potentially expanding the role's maximum effective permissions.

### Security Context

- Impairing defenses allows adversaries to operate freely by removing security controls that would otherwise detect or block their activity.
- Removing permission boundaries eliminates security guardrails, potentially granting an identity unrestricted access to cloud resources.

### Log Source

CloudTrail

### Sample Event
