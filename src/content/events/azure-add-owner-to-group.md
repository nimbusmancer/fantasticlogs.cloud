---
title: Add Owner To Group
description: Adds an owner to a group, granting the ability to modify group membership for lateral movement.
tactics:
  - privilege-escalation
techniques:
  - T1098
csp: Azure
service: Azure - Microsoft Entra ID
tags: ["Azure", "Microsoft Entra ID"]
---

### Event

Adds an owner to a group, granting the ability to modify group membership for lateral movement.

### Security Context

- Group owners can add or remove members, effectively controlling access to any resources the group is assigned to — including Azure RBAC roles, application access, and dynamic group-based policies.
- Adversaries target group ownership as an indirect privilege escalation path, gaining the ability to insert themselves or other compromised accounts into privileged groups.

### Log Source

Entra ID Audit Logs

### Sample Event
