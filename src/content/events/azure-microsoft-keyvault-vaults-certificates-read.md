---
title: Microsoft.Keyvault/Vaults/Certificates/Read
description: Reads a certificate stored in an Azure Key Vault.
tactics:
  - credential-access
  - discovery
techniques:
  - T1552
  - T1526
  - T1555
csp: Azure
service: Azure - Key Vault
tags: ["Azure", "Key Vault"]
---

### Event

Reads a certificate stored in an Azure Key Vault.

### Security Context

- Enumerating cloud resources helps adversaries map the environment to identify high-value targets, security controls, and potential pivot points.
- Accessing stored credentials or secrets can provide adversaries with keys to additional systems, enabling lateral movement and privilege escalation.

### Log Source

Key Vault Diagnostic Logs (AuditEvent)

### Sample Event
