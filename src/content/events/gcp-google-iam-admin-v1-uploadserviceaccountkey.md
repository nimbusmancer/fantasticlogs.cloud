---
title: google.iam.admin.v1.UploadServiceAccountKey
description: Uploads an external key to a service account, enabling persistent access that survives credential
  rotation.
tactics:
  - persistence
techniques:
  - T1098.001
csp: GCP
service: GCP - IAM
tags: ["GCP", "IAM"]
---

### Event

Uploads an external key to a service account, enabling persistent access that survives credential rotation.

### Security Context

- Uploading an externally generated key to a service account gives the attacker a credential they fully control — the private key never passes through GCP, making it invisible to key creation audit trails.
- This technique provides a stealthier persistence mechanism than creating keys through IAM, since the private key material is generated outside of GCP and never logged in Cloud Audit Logs.

### Log Source

Cloud Audit Logs

### Sample Event
