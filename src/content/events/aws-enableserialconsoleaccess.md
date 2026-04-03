---
title: EnableSerialConsoleAccess
description: Enables the EC2 Serial Console at the account level, allowing direct serial port access
  to instances for troubleshooting.
tactics:
  - lateral-movement
  - execution
techniques:
  - T1021
csp: AWS
service: AWS - EC2
tags: ["AWS", "EC2"]
---

### Event

Enables the EC2 Serial Console at the account level, allowing direct serial port access to instances for troubleshooting.

### Security Context

- Execution capabilities in cloud services can be abused to run malicious code, establish C2 channels, or perform reconnaissance.
- Using remote services for lateral movement allows adversaries to pivot between systems while leveraging legitimate access mechanisms.

### Log Source

CloudTrail

### Sample Event
