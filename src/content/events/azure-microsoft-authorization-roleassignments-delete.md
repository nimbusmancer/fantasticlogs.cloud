---
title: Microsoft.Authorization/roleAssignments/delete
description: Deletes a role assignment, removing access for legitimate users and disrupting operations.
tactics:
  - impact
techniques:
  - T1531
csp: Azure
service: Azure - Authorization
tags: ["Azure", "Authorization"]
---

### Event

Deletes a role assignment, removing access for legitimate users and disrupting operations.

### Security Context

- Deleting role assignments revokes access for legitimate users and service principals, disrupting operations and potentially locking out administrators during an active incident.
- Adversaries remove role assignments to deny defenders access to compromised resources, buying time to complete their objectives before remediation can begin.

### Log Source

Azure Activity Log

### Sample Event
