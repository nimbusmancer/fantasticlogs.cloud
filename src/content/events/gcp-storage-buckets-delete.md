---
title: storage.buckets.delete
description: Permanently deletes a GCP Cloud Storage bucket; the bucket must be empty before deletion.
tactics:
  - impact
  - defense-evasion
techniques:
  - T1485
  - T1562
csp: GCP
service: GCP - Cloud Storage
tags: ["GCP", "Cloud Storage"]
---

### Event

Permanently deletes a GCP Cloud Storage bucket; the bucket must be empty before deletion.

### Security Context

- Impairing defenses allows adversaries to operate freely by removing security controls that would otherwise detect or block their activity.
- Destructive deletion of cloud resources can cause significant operational disruption, data loss, and extended recovery times.

### Log Source

Cloud Audit Logs

### Sample Event
