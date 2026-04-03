---
title: CreateVirtualMFADevice
description: Creates a virtual MFA device that can be associated with an IAM user for multi-factor
  authentication.
tactics:
  - persistence
techniques:
  - T1098
csp: AWS
service: AWS - IAM
tags: ["AWS", "IAM"]
---

### Event

Creates a virtual MFA device, potentially allowing an attacker to register MFA on a compromised account for persistent access.

### Security Context

- Registering an attacker-controlled MFA device on a compromised account locks out the legitimate owner and ensures the adversary maintains access even if the password is reset.
- This technique provides strong persistence by tying account access to a secret the attacker controls, making remediation more complex than simple credential rotation.

### Log Source

CloudTrail

### Sample Event
