---
title: Microsoft.KeyVault/vaults/accessPolicies/write
description: Modifies Key Vault access policies, potentially granting unauthorized access to secrets,
  keys, and certificates.
tactics:
  - credential-access
techniques:
  - T1555
csp: Azure
service: Azure - Key Vault
tags: ["Azure", "Key Vault"]
---

### Event

Modifies Key Vault access policies, potentially granting unauthorized access to secrets, keys, and certificates.

### Security Context

- Key Vault access policies control who can read, list, and manage secrets, keys, and certificates; modifying them can grant an adversary access to stored credentials, encryption keys, and TLS certificates.
- Adversaries modify access policies to grant themselves or a compromised identity permissions to retrieve secrets, which often contain database connection strings, API keys, and other sensitive credentials.

### Log Source

Azure Activity Log

### Sample Event
