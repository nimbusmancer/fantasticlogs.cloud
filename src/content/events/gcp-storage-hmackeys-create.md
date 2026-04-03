---
title: storage.hmacKeys.create
description: Creates HMAC keys for S3-compatible access to Cloud Storage, providing a persistent access
  mechanism often missed by defenders.
tactics:
  - persistence
techniques:
  - T1098.001
csp: GCP
service: GCP - Cloud Storage
tags: ["GCP", "Cloud Storage"]
---

### Event

Creates HMAC keys for S3-compatible access to Cloud Storage, providing a persistent access mechanism often missed by defenders.

### Security Context

- HMAC keys provide S3-compatible access to Cloud Storage using access key ID and secret pairs, creating a persistent credential that is separate from standard OAuth tokens and service account keys.
- Defenders often overlook HMAC keys during credential rotation and incident response because they exist outside the standard IAM key management workflow, making them an effective persistence mechanism.

### Log Source

Cloud Audit Logs

### Sample Event
