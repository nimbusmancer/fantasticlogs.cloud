---
title: PutKeyPolicy
description: Modifies a KMS key policy to grant cross-account access or expand key usage permissions.
tactics:
  - privilege-escalation
techniques:
  - T1098
csp: AWS
service: AWS - KMS
tags: ["AWS", "KMS"]
---

### Event

Modifies a KMS key policy to grant cross-account access or expand key usage permissions.

### Security Context

- KMS key policies are resource-based policies that can grant any AWS principal full cryptographic operations, enabling an attacker to decrypt sensitive data or grant cross-account access to encryption keys.
- Modifying a key policy to add an external account effectively exfiltrates the ability to decrypt data without needing to move the encrypted data itself.

### Log Source

CloudTrail

### Sample Event
