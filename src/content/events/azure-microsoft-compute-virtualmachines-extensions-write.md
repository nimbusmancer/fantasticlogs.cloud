---
title: Microsoft.Compute/Virtualmachines/Extensions/Write
description: Installs or updates a VM extension on an Azure virtual machine, which can run scripts
  or install software agents.
tactics:
  - persistence
  - execution
techniques:
  - T1059
  - T1546
csp: Azure
service: Azure - Compute
tags: ["Azure", "Compute"]
---

### Event

Installs or updates a VM extension on an Azure virtual machine, which can run scripts or install software agents.

### Security Context

- Command execution capabilities can be leveraged by adversaries to run arbitrary scripts and tools within the cloud environment.

### Log Source

Azure Activity Log

### Sample Event
