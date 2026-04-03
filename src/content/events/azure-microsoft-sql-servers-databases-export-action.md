---
title: Microsoft.Sql/Servers/Databases/Export/Action
description: Exports an Azure SQL Database to a BACPAC file stored in Azure Blob Storage.
tactics:
  - exfiltration
  - collection
techniques:
  - T1537
  - T1530
csp: Azure
service: Azure - Azure SQL
tags: ["Azure", "Azure SQL"]
---

### Event

Exports an Azure SQL Database to a BACPAC file stored in Azure Blob Storage.

### Security Context

- Accessing cloud storage objects can expose sensitive data including backups, configuration files, application data, and customer information.
- Transferring data to external cloud accounts or regions can bypass network-based data loss prevention controls and exfiltrate large volumes of data.

### Log Source

Azure Activity Log

### Sample Event
