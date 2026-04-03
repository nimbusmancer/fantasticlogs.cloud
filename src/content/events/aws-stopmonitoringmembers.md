---
title: StopMonitoringMembers
description: Stops GuardDuty from monitoring specified member accounts under an administrator account.
tactics:
  - defense-evasion
techniques:
  - T1562
csp: AWS
service: AWS - GuardDuty
tags: ["AWS", "GuardDuty"]
---

### Event

Stops GuardDuty from monitoring specified member accounts under an administrator account.

### Security Context

- Impairing defenses allows adversaries to operate freely by removing security controls that would otherwise detect or block their activity.
- Tampering with cloud security services blinds defenders to threats and may indicate an adversary is preparing for further malicious activity.
- Modifications to logging and monitoring infrastructure can create blind spots that allow adversary activity to go undetected.

### Log Source

CloudTrail

### Sample Event
