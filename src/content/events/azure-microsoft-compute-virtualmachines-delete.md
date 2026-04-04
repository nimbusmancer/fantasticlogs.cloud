---
title: Microsoft.Compute/virtualMachines/delete
description: Permanently deletes an Azure virtual machine.
tactics:
  - impact
  - defense-evasion
techniques:
  - T1485
  - T1562
csp: Azure
service: Azure - Compute
tags: ["Azure", "Compute"]
---

### Event

Permanently deletes an Azure virtual machine.

### Security Context

- Impairing defenses allows adversaries to operate freely by removing security controls that would otherwise detect or block their activity.
- Destructive deletion of cloud resources can cause significant operational disruption, data loss, and extended recovery times.

### Log Source

Azure Activity Log

### Sample Event
