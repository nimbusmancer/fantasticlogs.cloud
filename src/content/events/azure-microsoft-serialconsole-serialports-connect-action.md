---
title: Microsoft.SerialConsole/serialPorts/connect/action
description: Connects to the serial console of an Azure VM, providing low-level access without
  requiring network connectivity.
tactics:
  - lateral-movement
  - execution
techniques:
  - T1021
csp: Azure
service: Azure - Compute
tags: ["Azure", "Compute"]
---

### Event

Connects to the serial console of an Azure VM, providing low-level access without requiring network connectivity.

### Security Context

- Execution capabilities in cloud services can be abused to run malicious code, establish C2 channels, or perform reconnaissance.
- Using remote services for lateral movement allows adversaries to pivot between systems while leveraging legitimate access mechanisms.

### Log Source

Azure Activity Log

### Sample Event
