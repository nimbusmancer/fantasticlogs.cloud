---
title: storage.setIamPermissions
description: Sets the IAM policy on a Cloud Storage bucket or object, controlling which principals
  can access it.
tactics:
  - defense-evasion
  - privilege-escalation
  - collection
techniques:
  - T1562
  - T1530
csp: GCP
service: GCP - Cloud Storage
tags: ["GCP", "Cloud Storage"]
---

### Event

Sets the IAM policy on a Cloud Storage bucket or object, controlling which principals can access it.

### Security Context

- Impairing defenses allows adversaries to operate freely by removing security controls that would otherwise detect or block their activity.
- Escalating privileges enables adversaries to access sensitive resources and perform administrative actions beyond their initial access level.
- Accessing cloud storage objects can expose sensitive data including backups, configuration files, application data, and customer information.

### Log Source

Cloud Audit Logs

### Sample Event
