---
title: Microsoft.Batch/batchAccounts/listKeys/action
description: Lists the access keys for an Azure Batch account, exposing credentials used to authenticate
  Batch API calls.
tactics:
  - credential-access
  - discovery
techniques:
  - T1552
  - T1526
csp: Azure
service: Azure - Batch
tags: ["Azure", "Batch"]
---

### Event

Lists the access keys for an Azure Batch account, exposing credentials used to authenticate Batch API calls.

### Security Context

- Enumerating cloud resources helps adversaries map the environment to identify high-value targets, security controls, and potential pivot points.
- Accessing stored credentials or secrets can provide adversaries with keys to additional systems, enabling lateral movement and privilege escalation.

### Log Source

Azure Activity Log

### Sample Event
