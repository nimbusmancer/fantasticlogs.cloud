---
title: Microsoft.Automation/Automationaccounts/Webhooks/Write
description: Creates or updates a webhook that can trigger an Azure Automation runbook remotely.
tactics:
  - persistence
  - execution
techniques:
  - T1072
  - T1546
csp: Azure
service: Azure - Automation
tags: ["Azure", "Automation"]
---

### Event

Creates or updates a webhook that can trigger an Azure Automation runbook remotely.

### Security Context

- Automation services can be weaponized to execute scripts across multiple resources simultaneously, enabling rapid lateral movement.

### Log Source

Azure Activity Log

### Sample Event
