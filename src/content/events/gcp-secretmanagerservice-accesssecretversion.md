---
title: SecretManagerService.AccessSecretVersion
description: Retrieves the plaintext value of a specific secret version from GCP Secret Manager.
tactics:
  - credential-access
  - discovery
techniques:
  - T1552
  - T1526
csp: GCP
service: GCP - Secret Manager
tags: ["GCP", "Secret Manager"]
---

### Event

Retrieves the plaintext value of a specific secret version from GCP Secret Manager.

### Security Context

- Enumerating cloud resources helps adversaries map the environment to identify high-value targets, security controls, and potential pivot points.
- Accessing stored credentials or secrets can provide adversaries with keys to additional systems, enabling lateral movement and privilege escalation.

### Log Source

Cloud Audit Logs

### Sample Event
