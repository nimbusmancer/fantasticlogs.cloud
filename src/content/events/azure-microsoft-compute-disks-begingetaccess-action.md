---
title: Microsoft.Compute/Disks/Begingetaccess/Action
description: Generates a time-limited SAS URL to access or download the data of an Azure managed
  disk.
tactics:
  - collection
  - exfiltration
techniques:
  - T1530
  - T1537
csp: Azure
service: Azure - Compute
tags: ["Azure", "Compute"]
---

### Event

Generates a time-limited SAS URL to access or download the data of an Azure managed disk.

### Security Context

- Accessing cloud storage objects can expose sensitive data including backups, configuration files, application data, and customer information.
- Transferring data to external cloud accounts or regions can bypass network-based data loss prevention controls and exfiltrate large volumes of data.

### Log Source

Azure Activity Log

### Sample Event
