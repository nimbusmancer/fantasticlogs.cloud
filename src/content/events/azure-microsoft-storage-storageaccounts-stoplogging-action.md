---
title: Microsoft.Storage/Storageaccounts/Stoplogging/Action
description: Stops logging for an Azure Storage account, disabling the collection of storage analytics logs.
tactics:
  - defense-evasion
techniques:
  - T1562.008
csp: Azure
service: Azure - Azure Storage
tags: ["Azure", "Azure Storage"]
---

### Event

Stops logging for an Azure Storage account, disabling the collection of storage analytics logs that record read, write, and delete requests against blob, table, and queue services.


### Security Context

- Impairing defenses allows adversaries to operate freely by removing security controls that would otherwise detect or block their activity.
- Cloud storage services are frequent targets for data theft, as they often contain sensitive files, backups, and application data.
- Modifications to logging and monitoring infrastructure can create blind spots that allow adversary activity to go undetected.

### Log Source

Azure Activity Log

### Sample Event
