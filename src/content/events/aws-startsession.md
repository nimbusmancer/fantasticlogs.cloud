---
title: StartSession
description: Starts an interactive Systems Manager Session Manager session with a managed EC2 instance
  or on-premises server.
tactics:
  - lateral-movement
  - execution
techniques:
  - T1651
  - T1059
  - T1021
csp: AWS
service: AWS - SSM
tags: ["AWS", "SSM"]
---

### Event

Starts an interactive Systems Manager Session Manager session with a managed EC2 instance or on-premises server.

### Security Context

- Remote command execution services provide adversaries with direct OS-level access to managed instances, often without requiring SSH or RDP.
- Using remote services for lateral movement allows adversaries to pivot between systems while leveraging legitimate access mechanisms.

### Log Source

CloudTrail

### Sample Event
