---
title: SharedSnapshotVolumeCreated
description: Records the creation of an EBS volume from a snapshot shared by another AWS account.
tactics:
  - collection
  - exfiltration
techniques:
  - T1537
  - T1530
csp: AWS
service: AWS - EC2
tags: ["AWS", "EC2"]
---

### Event

Records the creation of an EBS volume from a snapshot shared by another AWS account.

### Security Context

- Accessing cloud storage objects can expose sensitive data including backups, configuration files, application data, and customer information.
- Transferring data to external cloud accounts or regions can bypass network-based data loss prevention controls and exfiltrate large volumes of data.

### Log Source

CloudTrail

### Sample Event
