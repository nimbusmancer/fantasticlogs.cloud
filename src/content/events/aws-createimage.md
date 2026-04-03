---
title: CreateImage
description: Creates an Amazon Machine Image (AMI) from a running or stopped EC2 instance, capturing
  its disk state for reuse.
tactics:
  - collection
  - exfiltration
techniques:
  - T1530
  - T1537
csp: AWS
service: AWS - EC2
tags: ["AWS", "EC2"]
---

### Event

Creates an Amazon Machine Image (AMI) from a running or stopped EC2 instance, capturing its disk state for reuse.

### Security Context

- Accessing cloud storage objects can expose sensitive data including backups, configuration files, application data, and customer information.
- Transferring data to external cloud accounts or regions can bypass network-based data loss prevention controls and exfiltrate large volumes of data.

### Log Source

CloudTrail

### Sample Event
