---
title: ModifySnapshotAttribute
description: Modifies the permissions of an EBS snapshot, such as making it public or sharing it
  with specific AWS accounts.
tactics:
  - exfiltration
  - collection
techniques:
  - T1537
  - T1530
csp: AWS
service: AWS - EC2
tags: ["AWS", "EC2"]
---

### Event

Modifies the permissions of an EBS snapshot, such as making it public or sharing it with specific AWS accounts.

### Security Context

- Accessing cloud storage objects can expose sensitive data including backups, configuration files, application data, and customer information.
- Transferring data to external cloud accounts or regions can bypass network-based data loss prevention controls and exfiltrate large volumes of data.

### Log Source

CloudTrail

### Sample Event
