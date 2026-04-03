---
title: ResumeSession
description: Resumes a previously disconnected Systems Manager Session Manager session with a managed
  instance.
tactics:
  - lateral-movement
  - execution
techniques:
  - T1021
  - T1059
csp: AWS
service: AWS - SSM
tags: ["AWS", "SSM"]
---

### Event

Resumes a previously disconnected Systems Manager Session Manager session with a managed instance.

### Security Context

- Remote command execution services provide adversaries with direct OS-level access to managed instances, often without requiring SSH or RDP.
- Using remote services for lateral movement allows adversaries to pivot between systems while leveraging legitimate access mechanisms.

### Log Source

CloudTrail

### Sample Event
