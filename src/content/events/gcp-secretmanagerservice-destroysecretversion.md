---
title: SecretManagerService.DestroySecretVersion
description: Permanently destroys a specific version of a secret in GCP Secret Manager, making
  its data irrecoverable.
tactics:
  - impact
  - defense-evasion
techniques:
  - T1485
  - T1562
csp: GCP
service: GCP - Secret Manager
tags: ["GCP", "Secret Manager"]
---

### Event

Permanently destroys a specific version of a secret in GCP Secret Manager, making its data irrecoverable.

### Security Context

- Impairing defenses allows adversaries to operate freely by removing security controls that would otherwise detect or block their activity.
- Destructive deletion of cloud resources can cause significant operational disruption, data loss, and extended recovery times.

### Log Source

Cloud Audit Logs

### Sample Event
