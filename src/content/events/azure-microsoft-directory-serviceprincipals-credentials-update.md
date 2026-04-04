---
title: Microsoft.Directory/servicePrincipals/credentials/update
description: Adds or updates credentials (client secrets or certificates) for an Entra ID service
  principal.
tactics:
  - credential-access
  - persistence
  - privilege-escalation
techniques:
  - T1098.001
csp: Azure
service: Azure - Microsoft Entra ID
tags: ["Azure", "Microsoft Entra ID"]
---

### Event

Adds or updates credentials (client secrets or certificates) for an Entra ID service principal.

### Security Context

- Creating long-lived access keys or credentials provides persistent access that survives password resets and session revocations.
- Escalating privileges enables adversaries to access sensitive resources and perform administrative actions beyond their initial access level.
- Accessing credential stores is a high-priority adversary objective that can unlock access to additional services, accounts, and environments.

### Log Source

Entra ID Audit Logs

### Sample Event
