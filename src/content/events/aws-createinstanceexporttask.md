---
title: CreateInstanceExportTask
description: Exports an EC2 instance as a virtual machine image to an S3 bucket in a format such
  as OVF or VMDK.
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

Exports an EC2 instance as a virtual machine image to an S3 bucket in a format such as OVF or VMDK.

### Security Context

- Accessing cloud storage objects can expose sensitive data including backups, configuration files, application data, and customer information.
- Transferring data to external cloud accounts or regions can bypass network-based data loss prevention controls and exfiltrate large volumes of data.

### Log Source

CloudTrail

### Sample Event
