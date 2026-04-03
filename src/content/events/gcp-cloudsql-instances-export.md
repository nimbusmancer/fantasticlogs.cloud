---
title: cloudsql.instances.export
description: Exports data from a Cloud SQL instance to a Cloud Storage bucket.
tactics:
  - exfiltration
  - collection
techniques:
  - T1537
  - T1530
csp: GCP
service: GCP - Cloud SQL
tags: ["GCP", "Cloud SQL"]
---

### Event

Exports data from a Cloud SQL instance to a Cloud Storage bucket.

### Security Context

- Accessing cloud storage objects can expose sensitive data including backups, configuration files, application data, and customer information.
- Transferring data to external cloud accounts or regions can bypass network-based data loss prevention controls and exfiltrate large volumes of data.

### Log Source

Cloud Audit Logs

### Sample Event
