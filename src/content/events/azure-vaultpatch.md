---
title: VaultPatch
description: Updates the properties of an Azure Key Vault, such as its access policies, network
  rules, or soft-delete configuration.
tactics:
  - defense-evasion
  - credential-access
techniques:
  - T1562
  - T1555
csp: Azure
service: Azure - Azure Key Vault
tags: ["Azure", "Azure Key Vault"]
---

### Event

Updates the properties of an Azure Key Vault, such as its access policies, network rules, or soft-delete configuration.

### Security Context

- Impairing defenses allows adversaries to operate freely by removing security controls that would otherwise detect or block their activity.
- Credential harvesting enables adversaries to expand their access by obtaining authentication material for additional services and accounts.

### Log Source

Azure Activity Log

### Sample Event
