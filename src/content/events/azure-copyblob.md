---
title: CopyBlob
description: Copies a blob within or between Azure Storage accounts or containers.
tactics:
  - collection
  - exfiltration
techniques:
  - T1530
  - T1537
csp: Azure
service: Azure - Azure Blob Storage
tags: ["Azure", "Azure Blob Storage"]
---

### Event

Copies a blob within or between Azure Storage accounts or containers.

### Security Context

- Accessing cloud storage objects can expose sensitive data including backups, configuration files, application data, and customer information.
- Transferring data to external cloud accounts or regions can bypass network-based data loss prevention controls and exfiltrate large volumes of data.

### Log Source

Azure Storage Diagnostic Logs (StorageBlobLogs)

### Sample Event
