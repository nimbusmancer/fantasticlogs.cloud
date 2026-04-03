---
title: microsoft.operationalinsights/workspaces/sharedkeys/action
description: Retrieves the primary and secondary access keys for a Log Analytics workspace.
tactics:
  - credential-access
  - discovery
techniques:
  - T1552
  - T1526
csp: Azure
service: Azure - Log Analytics
tags: ["Azure", "Log Analytics"]
---

### Event

Retrieves the primary and secondary access keys for a Log Analytics workspace.

### Security Context

- Enumerating cloud resources helps adversaries map the environment to identify high-value targets, security controls, and potential pivot points.
- Accessing stored credentials or secrets can provide adversaries with keys to additional systems, enabling lateral movement and privilege escalation.

### Log Source

Azure Activity Log

### Sample Event
