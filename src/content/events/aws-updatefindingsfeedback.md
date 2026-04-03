---
title: UpdateFindingsFeedback
description: Updates the feedback status on GuardDuty findings, marking them as useful or not useful.
tactics:
  - defense-evasion
techniques:
  - T1562.001
csp: AWS
service: AWS - GuardDuty
tags: ["AWS", "GuardDuty"]
---

### Event

Updates the feedback status on GuardDuty findings, marking them as useful or not useful.

### Security Context

- Marking findings as false positives suppresses them from default GuardDuty views and can influence automated suppression rules, allowing adversaries to hide evidence of their activity from SOC analysts.
- This is a targeted defense evasion technique where an attacker with sufficient permissions manipulates the feedback mechanism designed for tuning, turning it into a tool for concealment.

### Log Source

CloudTrail

### Sample Event
