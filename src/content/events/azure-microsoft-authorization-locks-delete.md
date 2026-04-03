---
title: Microsoft.Authorization-Locks-Delete
description: Deletes a resource lock, removing protection against deletion or modification of critical
  resources.
tactics:
  - defense-evasion
techniques:
  - T1562
csp: Azure
service: Azure - Authorization
tags: ["Azure", "Authorization"]
---

### Event

Deletes a resource lock, removing protection against deletion or modification of critical resources.

### Security Context

- Resource locks are a safeguard that prevents accidental or malicious deletion and modification of critical Azure resources; removing them is a prerequisite for destructive actions.
- Adversaries delete resource locks to clear the path for resource deletion, configuration changes, or data destruction that would otherwise be blocked by the lock.

### Log Source

Azure Activity Log

### Sample Event
