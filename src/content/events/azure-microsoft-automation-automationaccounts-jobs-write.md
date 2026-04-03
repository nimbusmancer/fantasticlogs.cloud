---
title: Microsoft.Automation/Automationaccounts/Jobs/Write
description: Creates or starts a runbook job in an Azure Automation account.
tactics:
  - execution
  - persistence
techniques:
  - T1072
  - T1059
csp: Azure
service: Azure - Automation
tags: ["Azure", "Automation"]
---

### Event

Creates or starts a runbook job in an Azure Automation account.

### Security Context

- Automation services can be weaponized to execute scripts across multiple resources simultaneously, enabling rapid lateral movement.

### Log Source

Azure Activity Log

### Sample Event
