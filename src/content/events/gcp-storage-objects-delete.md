---
title: storage.objects.delete
description: Deletes objects from Cloud Storage, used in data destruction or anti-forensics operations.
tactics:
  - impact
techniques:
  - T1485
csp: GCP
service: GCP - Cloud Storage
tags: ["GCP", "Cloud Storage"]
---

### Event

Deletes objects from Cloud Storage, used in data destruction or anti-forensics operations.

### Security Context

- Deleting Cloud Storage objects can permanently destroy data if versioning is not enabled, causing irreversible data loss for backups, application data, and forensic evidence.
- Adversaries delete storage objects as part of destructive attacks, ransomware operations, or anti-forensics cleanup to remove evidence of exfiltrated data or staging buckets.

### Log Source

Cloud Audit Logs

### Sample Event
