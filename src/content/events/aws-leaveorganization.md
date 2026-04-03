---
title: LeaveOrganization
description: Removes the current member account from its AWS Organization; the management account
  cannot leave.
tactics:
  - defense-evasion
techniques:
  - T1562
csp: AWS
service: AWS - Organizations
tags: ["AWS", "Organizations"]
---

### Event

Removes the current member account from its AWS Organization; the management account cannot leave.

### Security Context

- Impairing defenses allows adversaries to operate freely by removing security controls that would otherwise detect or block their activity.

### Log Source

CloudTrail

### Sample Event
