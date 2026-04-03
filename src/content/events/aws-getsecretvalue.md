---
title: GetSecretValue
description: Retrieves the plaintext value of a secret stored in AWS Secrets Manager.
tactics:
  - credential-access
  - discovery
techniques:
  - T1552
  - T1526
csp: AWS
service: AWS - SecretsManager
tags: ["AWS", "SecretsManager"]
---

### Event

Retrieves the plaintext value of a secret stored in AWS Secrets Manager.

### Security Context

- Enumerating cloud resources helps adversaries map the environment to identify high-value targets, security controls, and potential pivot points.
- Accessing stored credentials or secrets can provide adversaries with keys to additional systems, enabling lateral movement and privilege escalation.

### Log Source

CloudTrail

### Sample Event
