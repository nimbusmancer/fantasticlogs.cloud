---
title: bigquery.jobs.insert
description: Creates and submits a BigQuery job (query, load, export, or copy) that accesses or
  transforms data in BigQuery datasets.
tactics:
  - collection
  - exfiltration
techniques:
  - T1530
  - T1537
csp: GCP
service: GCP - BigQuery
tags: ["GCP", "BigQuery"]
---

### Event

Creates and submits a BigQuery job (query, load, export, or copy) that accesses or transforms data in BigQuery datasets.

### Security Context

- Accessing cloud storage objects can expose sensitive data including backups, configuration files, application data, and customer information.
- Transferring data to external cloud accounts or regions can bypass network-based data loss prevention controls and exfiltrate large volumes of data.

### Log Source

Cloud Audit Logs

### Sample Event
