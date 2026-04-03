---
title: Microsoft.Automation/Automationaccounts/Credentials/Read
description: Reads credential assets stored in an Azure Automation account, potentially exposing
  sensitive authentication data.
tactics:
  - credential-access
  - discovery
techniques:
  - T1552
  - T1526
csp: Azure
service: Azure - Automation
tags: ["Azure", "Automation"]
---

### Event

Reads credential assets stored in an Azure Automation account, potentially exposing sensitive authentication data.

### Security Context

- Enumerating cloud resources helps adversaries map the environment to identify high-value targets, security controls, and potential pivot points.
- Accessing stored credentials or secrets can provide adversaries with keys to additional systems, enabling lateral movement and privilege escalation.

### Log Source

Azure Activity Log

### Sample Event
