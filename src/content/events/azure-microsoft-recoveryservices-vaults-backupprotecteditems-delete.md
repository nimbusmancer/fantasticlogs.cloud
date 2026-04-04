---
title: Microsoft.RecoveryServices/vaults/backupProtectedItems/delete
description: Removes a protected item from Azure Backup, stopping protection and deleting associated
  backup data.
tactics:
  - impact
  - defense-evasion
techniques:
  - T1485
  - T1562
csp: Azure
service: Azure - Backup
tags: ["Azure", "Backup"]
---

### Event

Removes a protected item from Azure Backup, stopping protection and deleting associated backup data.

### Security Context

- Impairing defenses allows adversaries to operate freely by removing security controls that would otherwise detect or block their activity.
- Destructive deletion of cloud resources can cause significant operational disruption, data loss, and extended recovery times.

### Log Source

Azure Activity Log

### Sample Event
