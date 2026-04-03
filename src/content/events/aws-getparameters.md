---
title: GetParameters
description: Retrieves one or more parameters from AWS Systems Manager Parameter Store, optionally
  decrypting SecureString values.
tactics:
  - credential-access
  - discovery
techniques:
  - T1552
  - T1526
csp: AWS
service: AWS - SSM
tags: ["AWS", "SSM"]
---

### Event

Retrieves one or more parameters from AWS Systems Manager Parameter Store, optionally decrypting SecureString values.

### Security Context

- Enumerating cloud resources helps adversaries map the environment to identify high-value targets, security controls, and potential pivot points.
- Accessing stored credentials or secrets can provide adversaries with keys to additional systems, enabling lateral movement and privilege escalation.

### Log Source

CloudTrail

### Sample Event
