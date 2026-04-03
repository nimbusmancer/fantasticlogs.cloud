---
title: Microsoft.Compute/Virtualmachines/Runcommand/Action
description: Executes a script or command on an Azure VM without requiring network-based access
  such as SSH or RDP.
tactics:
  - execution
  - lateral-movement
techniques:
  - T1651
  - T1059
  - T1021
csp: Azure
service: Azure - Compute
tags: ["Azure", "Compute"]
---

### Event

Executes a script or command on an Azure VM without requiring network-based access such as SSH or RDP.

### Security Context

- Remote command execution services provide adversaries with direct OS-level access to managed instances, often without requiring SSH or RDP.
- Using remote services for lateral movement allows adversaries to pivot between systems while leveraging legitimate access mechanisms.

### Log Source

Azure Activity Log

### Sample Event
