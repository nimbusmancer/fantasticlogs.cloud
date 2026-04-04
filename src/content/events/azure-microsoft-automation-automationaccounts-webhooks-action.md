---
title: Microsoft.Automation/automationAccounts/webhooks/action
description: Triggers an Azure Automation runbook via a webhook invocation.
tactics:
  - execution
techniques:
  - T1072
  - T1059
csp: Azure
service: Azure - Automation
tags: ["Azure", "Automation"]
---

### Event

Triggers an Azure Automation runbook via a webhook invocation.

### Security Context

- Automation services can be weaponized to execute scripts across multiple resources simultaneously, enabling rapid lateral movement.

### Log Source

Azure Activity Log

### Sample Event
