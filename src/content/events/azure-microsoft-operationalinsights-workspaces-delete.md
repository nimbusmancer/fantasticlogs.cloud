---
title: Microsoft.OperationalInsights/workspaces/delete
description: Permanently deletes a Log Analytics workspace and its stored data.
tactics:
  - defense-evasion
  - impact
techniques:
  - T1562.008
  - T1485
csp: Azure
service: Azure - Log Analytics
tags: ["Azure", "Log Analytics"]
---

### Event

Permanently deletes a Log Analytics workspace and its stored data.

### Security Context

- Deleting or modifying audit logs destroys forensic evidence and prevents security teams from reconstructing the attack timeline.
- Destructive deletion of cloud resources can cause significant operational disruption, data loss, and extended recovery times.

### Log Source

Azure Activity Log

### Sample Event
