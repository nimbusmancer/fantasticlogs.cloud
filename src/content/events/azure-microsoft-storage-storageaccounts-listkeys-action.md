---
title: Microsoft.Storage/storageAccounts/listKeys/action
description: Lists the access keys for an Azure Storage account, exposing credentials that provide
  full data-plane access.
tactics:
  - credential-access
  - discovery
techniques:
  - T1552
  - T1526
csp: Azure
service: Azure - Azure Storage
tags: ["Azure", "Azure Storage"]
---

### Event

Lists the access keys for an Azure Storage account, exposing credentials that provide full data-plane access.

### Security Context

- Enumerating cloud resources helps adversaries map the environment to identify high-value targets, security controls, and potential pivot points.
- Accessing stored credentials or secrets can provide adversaries with keys to additional systems, enabling lateral movement and privilege escalation.
- Cloud storage services are frequent targets for data theft, as they often contain sensitive files, backups, and application data.

### Log Source

Azure Activity Log

### Sample Event
