---
title: EnableRegion
description: Enables a previously disabled AWS region for the account, making its services available
  for use.
tactics:
  - defense-evasion
  - persistence
techniques:
  - T1535
  - T1578
csp: AWS
service: AWS - Account Management
tags: ["AWS", "Account Management"]
---

### Event

Enables a previously disabled AWS region for the account, making its services available for use.

### Security Context

- This action can establish persistent access mechanisms that survive credential rotation and remain active until explicitly discovered and removed.

### Log Source

CloudTrail

### Sample Event
