---
title: Consent To Application
description: Records an admin or user granting an Entra ID application permission to access resources
  via an OAuth 2.0 consent grant.
tactics:
  - persistence
  - privilege-escalation
techniques:
  - T1528
  - T1098
csp: Azure
service: Azure - Microsoft Entra ID
tags: ["Azure", "Microsoft Entra ID"]
---

### Event

Records an admin or user granting an Entra ID application permission to access resources via an OAuth 2.0 consent grant.

### Security Context

- Account manipulation is a primary persistence technique, allowing adversaries to maintain access through modified permissions or credentials.

### Log Source

Entra ID Audit Logs

### Sample Event
