---
title: Microsoft.KeyVault/vaults/delete
description: Permanently deletes an Azure Key Vault; without soft-delete, all secrets, keys, and
  certificates are unrecoverable.
tactics:
  - impact
  - defense-evasion
techniques:
  - T1485
  - T1562
csp: Azure
service: Azure - Key Vault
tags: ["Azure", "Key Vault"]
---

### Event

Permanently deletes an Azure Key Vault; without soft-delete, all secrets, keys, and certificates are unrecoverable.

### Security Context

- Impairing defenses allows adversaries to operate freely by removing security controls that would otherwise detect or block their activity.
- Destructive deletion of cloud resources can cause significant operational disruption, data loss, and extended recovery times.

### Log Source

Azure Activity Log

### Sample Event
