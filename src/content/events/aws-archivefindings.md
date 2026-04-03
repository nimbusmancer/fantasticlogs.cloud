---
title: ArchiveFindings
description: Archives GuardDuty findings to suppress active security alerts from SOC visibility.
tactics:
  - defense-evasion
techniques:
  - T1562.001
csp: AWS
service: AWS - GuardDuty
tags: ["AWS", "GuardDuty"]
---

### Event

Archives GuardDuty findings to suppress active security alerts from SOC visibility.

### Security Context

- Archiving findings effectively hides active threats from SOC workflows by removing them from the default GuardDuty console view, allowing adversaries to operate undetected.
- Suppressing security alerts is a common defense evasion technique used after initial compromise to buy time for lateral movement and data exfiltration.

### Log Source

CloudTrail

### Sample Event
