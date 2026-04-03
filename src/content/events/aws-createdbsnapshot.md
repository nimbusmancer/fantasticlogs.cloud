---
title: CreateDBSnapshot
description: Creates a manual point-in-time snapshot of an RDS database instance for backup or
  recovery purposes.
tactics:
  - collection
  - exfiltration
techniques:
  - T1530
  - T1537
csp: AWS
service: AWS - RDS
tags: ["AWS", "RDS"]
---

### Event

Creates a manual point-in-time snapshot of an RDS database instance for backup or recovery purposes.

### Security Context

- Accessing cloud storage objects can expose sensitive data including backups, configuration files, application data, and customer information.
- Transferring data to external cloud accounts or regions can bypass network-based data loss prevention controls and exfiltrate large volumes of data.

### Log Source

CloudTrail

### Sample Event
