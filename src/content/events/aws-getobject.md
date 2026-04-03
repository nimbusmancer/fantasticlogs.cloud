---
title: GetObject
description: Retrieves (downloads) an object from an S3 bucket; logged in CloudTrail only when
  S3 data events are enabled.
tactics:
  - collection
  - exfiltration
techniques:
  - T1530
  - T1537
csp: AWS
service: AWS - S3
tags: ["AWS", "S3"]
---

### Event

Retrieves (downloads) an object from an S3 bucket; logged in CloudTrail only when S3 data events are enabled.

### Security Context

- Accessing cloud storage objects can expose sensitive data including backups, configuration files, application data, and customer information.
- Transferring data to external cloud accounts or regions can bypass network-based data loss prevention controls and exfiltrate large volumes of data.

### Log Source

CloudTrail

### Sample Event
