---
title: google.iam.admin.v1.DeleteServiceAccountKey
description: Deletes a service account key, potentially removing evidence of attacker-created credentials.
tactics:
  - defense-evasion
techniques:
  - T1070
csp: GCP
service: GCP - IAM
tags: ["GCP", "IAM"]
---

### Event

Deletes a service account key, potentially removing evidence of attacker-created credentials.

### Security Context

- Deleting a service account key removes the credential and its metadata from IAM, erasing evidence that the key was ever created and preventing forensic analysis of key usage patterns.
- Adversaries delete keys they previously created as a cleanup step after establishing alternative persistence mechanisms, covering tracks from incident responders reviewing service account key inventories.

### Log Source

Cloud Audit Logs

### Sample Event
