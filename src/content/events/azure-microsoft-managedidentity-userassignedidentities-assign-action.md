---
title: Microsoft.Managedidentity/Userassignedidentities/Assign/Action
description: Assigns a user-assigned managed identity to an Azure resource, enabling it to authenticate
  to other Azure services.
tactics:
  - privilege-escalation
  - persistence
techniques:
  - T1098
  - T1548
csp: Azure
service: Azure - Managed Identity
tags: ["Azure", "Managed Identity"]
---

### Event

Assigns a user-assigned managed identity to an Azure resource, enabling it to authenticate to other Azure services.

### Security Context

- Account manipulation is a primary persistence technique, allowing adversaries to maintain access through modified permissions or credentials.
- Abusing elevation control mechanisms allows adversaries to bypass intended access restrictions and operate with higher privileges.

### Log Source

Azure Activity Log

### Sample Event
