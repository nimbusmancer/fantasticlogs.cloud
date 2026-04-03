---
title: DisableKey
description: Disables a KMS encryption key, preventing any operations that depend on it until the key
  is re-enabled.
tactics:
  - impact
techniques:
  - T1489
csp: AWS
service: AWS - KMS
tags: ["AWS", "KMS"]
---

### Event

Disables a KMS encryption key, preventing any operations that depend on it until the key is re-enabled.

### Security Context

- Disabling a KMS key renders all data encrypted with that key inaccessible, causing immediate disruption to dependent services including S3, EBS, RDS, and other AWS resources.
- This technique mirrors ransomware patterns in cloud environments where adversaries disable or schedule deletion of encryption keys to hold data hostage or cause maximum operational impact.

### Log Source

CloudTrail

### Sample Event
