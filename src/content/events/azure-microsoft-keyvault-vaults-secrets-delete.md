---
title: Microsoft.Keyvault/Vaults/Secrets/Delete
description: Deletes a secret from an Azure Key Vault.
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

Deletes a secret from an Azure Key Vault.

### Security Context

- Impairing defenses allows adversaries to operate freely by removing security controls that would otherwise detect or block their activity.
- Destructive deletion of cloud resources can cause significant operational disruption, data loss, and extended recovery times.

### Log Source

Azure Activity Log

### Sample Event
