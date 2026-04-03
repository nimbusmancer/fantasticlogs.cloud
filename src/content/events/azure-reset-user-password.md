---
title: Reset User Password
description: Resets an Entra ID user's password through an administrative action.
tactics:
  - persistence
techniques:
  - T1098
csp: Azure
service: Azure - Microsoft Entra ID
tags: ["Azure", "Microsoft Entra ID"]
---

### Event

Resets an Entra ID user's password through an administrative action.

### Security Context

- Admin password resets set a new known password on the target account, giving the adversary immediate access without needing the original credentials.
- Adversaries with privileged directory roles reset passwords on high-value accounts to take over identities, escalate access, or maintain persistence through a controlled credential.

### Log Source

Entra ID Audit Logs

### Sample Event
