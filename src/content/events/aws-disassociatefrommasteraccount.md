---
title: DisassociateFromMasterAccount
description: Disassociates the current account from its GuardDuty administrator account, ending
  the delegated monitoring relationship.
tactics:
  - defense-evasion
techniques:
  - T1562.001
csp: AWS
service: AWS - GuardDuty
tags: ["AWS", "GuardDuty"]
---

### Event

Disassociates the current account from its GuardDuty administrator account, ending the delegated monitoring relationship.

### Security Context

- Disabling security monitoring tools eliminates visibility into adversary activity, allowing subsequent attack stages to proceed undetected.

### Log Source

CloudTrail

### Sample Event
