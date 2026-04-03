---
title: Disable Strong Authentication
description: Disables multi-factor authentication for a user account, weakening authentication security.
tactics:
  - persistence
techniques:
  - T1556
csp: Azure
service: Azure - Microsoft Entra ID
tags: ["Azure", "Microsoft Entra ID"]
---

### Event

Disables multi-factor authentication for a user account, weakening authentication security.

### Security Context

- Disabling MFA removes the second authentication factor, making the account vulnerable to password-only attacks and enabling persistent access with stolen credentials alone.
- Adversaries disable MFA on compromised accounts to ensure continued access even if the password is changed, and to avoid triggering MFA challenges during automated operations.

### Log Source

Entra ID Audit Logs

### Sample Event
