---
title: Add App Role Assignment To Service Principal
description: Grants an application role to a service principal, allowing it to act with that role's
  permissions within the application.
tactics:
  - privilege-escalation
  - persistence
techniques:
  - T1098
csp: Azure
service: Azure - Microsoft Entra ID
tags: ["Azure", "Microsoft Entra ID"]
---

### Event

Grants an application role to a service principal, allowing it to act with that role's permissions within the application.

### Security Context

- Account manipulation is a primary persistence technique, allowing adversaries to maintain access through modified permissions or credentials.

### Log Source

Entra ID Audit Logs

### Sample Event
