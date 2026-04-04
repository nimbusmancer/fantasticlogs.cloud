---
title: Microsoft.Storage/storageAccounts/regenerateKey/action
description: Regenerates one of the two access keys for an Azure Storage account, invalidating the previous
  key.
tactics:
  - credential-access
  - impact
techniques:
  - T1528
  - T1531
csp: Azure
service: Azure - Azure Storage
tags: ["Azure", "Azure Storage"]
---

### Event

Regenerates one of the two access keys for an Azure Storage account, invalidating the previous key.

### Security Context

- Regenerating storage account keys immediately invalidates the previous key, breaking all applications and services that were using it for authentication while granting the attacker the new key.
- This technique serves a dual purpose: the adversary obtains valid credentials to access storage data while simultaneously disrupting legitimate access, combining credential theft with operational impact.

### Log Source

Azure Activity Log

### Sample Event
