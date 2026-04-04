---
title: Microsoft.Directory/groups/members/update
description: Adds or removes members from an Entra ID security group or Microsoft 365 group.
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

Adds or removes members from an Entra ID security group or Microsoft 365 group.

### Security Context

- Adding users to privileged groups is a common persistence technique that grants broad permissions while appearing as routine administration.

### Log Source

Entra ID Audit Logs

### Sample Event
