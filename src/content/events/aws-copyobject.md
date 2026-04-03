---
title: CopyObject
description: Copies an object from one S3 location to another, within or across buckets, optionally
  modifying metadata or encryption.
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

Copies an object from one S3 location to another, within or across buckets, optionally modifying metadata or encryption.

### Security Context

- Accessing cloud storage objects can expose sensitive data including backups, configuration files, application data, and customer information.
- Transferring data to external cloud accounts or regions can bypass network-based data loss prevention controls and exfiltrate large volumes of data.

### Log Source

CloudTrail

### Sample Event
