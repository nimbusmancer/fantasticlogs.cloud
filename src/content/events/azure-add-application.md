---
title: Add Application
description: Creates and registers a new application in Microsoft Entra ID, establishing an identity
  that can authenticate and request access tokens.
tactics:
  - persistence
  - privilege-escalation
techniques:
  - T1136.003
  - T1098
csp: Azure
service: Azure - Microsoft Entra ID
tags: ["Azure", "Microsoft Entra ID"]
---

### Event

Creates and registers a new application in Microsoft Entra ID, establishing an identity that can authenticate and request access tokens.

### Security Context

- Account manipulation is a primary persistence technique, allowing adversaries to maintain access through modified permissions or credentials.
- Creating cloud accounts provides a durable backdoor that persists independently of any compromised user's credentials.

### Log Source

Entra ID Audit Logs

### Sample Event
