---
title: Microsoft.Compute/virtualMachines/write (CustomScriptExtension)
description: Creates or updates an Azure VM with a Custom Script Extension, executing a script
  on the VM at provisioning time.
tactics:
  - execution
  - persistence
techniques:
  - T1059
  - T1546
csp: Azure
service: Azure - Compute
tags: ["Azure", "Compute"]
---

### Event

Creates or updates an Azure VM with a Custom Script Extension, executing a script on the VM at provisioning time.

### Security Context

- Command execution capabilities can be leveraged by adversaries to run arbitrary scripts and tools within the cloud environment.

### Log Source

Azure Activity Log

### Sample Event
