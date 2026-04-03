---
title: StartExportTask
description: Starts an export of an RDS snapshot to Amazon S3 in Apache Parquet format for use
  in analytics.
tactics:
  - exfiltration
  - collection
techniques:
  - T1537
  - T1530
csp: AWS
service: AWS - RDS
tags: ["AWS", "RDS"]
---

### Event

Starts an export of an RDS snapshot to Amazon S3 in Apache Parquet format for use in analytics.

### Security Context

- Accessing cloud storage objects can expose sensitive data including backups, configuration files, application data, and customer information.
- Transferring data to external cloud accounts or regions can bypass network-based data loss prevention controls and exfiltrate large volumes of data.

### Log Source

CloudTrail

### Sample Event
