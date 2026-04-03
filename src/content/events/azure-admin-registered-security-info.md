---
title: Admin Registered Security Info
description: Records an administrator registering authentication methods (e.g., MFA) on behalf
  of another user in Entra ID.
tactics:
  - persistence
techniques:
  - T1556.006
  - T1098
csp: Azure
service: Azure - Microsoft Entra ID
tags: ["Azure", "Microsoft Entra ID"]
---

### Event

Records an administrator registering authentication methods (e.g., MFA) on behalf of another user in Entra ID.

### Security Context

- Account manipulation is a primary persistence technique, allowing adversaries to maintain access through modified permissions or credentials.

### Log Source

Entra ID Audit Logs

### Sample Event
