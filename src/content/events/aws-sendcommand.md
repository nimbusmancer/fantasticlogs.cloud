---
title: SendCommand
description: Remotely executes a command or script on one or more managed instances via AWS Systems
  Manager Run Command.
tactics:
  - execution
  - lateral-movement
techniques:
  - T1651
  - T1059
csp: AWS
service: AWS - SSM
tags: ["AWS", "SSM"]
---

### Event

Remotely executes a command or script on one or more managed instances via AWS Systems Manager Run Command.

### Security Context

- Remote command execution services provide adversaries with direct OS-level access to managed instances, often without requiring SSH or RDP.
- Lateral movement techniques allow adversaries to expand their foothold by accessing additional systems and services within the environment.

### Log Source

CloudTrail

### Sample Event
