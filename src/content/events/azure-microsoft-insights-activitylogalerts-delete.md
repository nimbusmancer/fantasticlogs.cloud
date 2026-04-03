---
title: Microsoft.Insights-Activitylogalerts-Delete
description: Deletes an activity log alert rule, disabling security detection and notification capabilities.
tactics:
  - defense-evasion
techniques:
  - T1562.001
csp: Azure
service: Azure - Monitor
tags: ["Azure", "Monitor"]
---

### Event

Deletes an activity log alert rule, disabling security detection and notification capabilities.

### Security Context

- Activity log alerts trigger notifications when specific operations occur in the Azure subscription; deleting them blinds the security team to critical events like role assignments, resource deletions, or policy changes.
- Adversaries delete alert rules to prevent automated detection and notification of their subsequent actions, ensuring that security teams are not alerted during the attack.

### Log Source

Azure Activity Log

### Sample Event
