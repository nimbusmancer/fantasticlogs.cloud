---
title: DeleteVirtualMFADevice
description: Deletes a virtual MFA device, weakening account security by removing multi-factor authentication.
tactics:
  - persistence
techniques:
  - T1098
csp: AWS
service: AWS - IAM
tags: ["AWS", "IAM"]
---

### Event

Deletes a virtual MFA device, weakening account security by removing multi-factor authentication.

### Security Context

- Removing MFA from an account eliminates the second authentication factor, making the account vulnerable to password-only attacks and lowering the bar for persistent access.
- Adversaries delete MFA devices as a precursor to account takeover, ensuring they can authenticate with stolen credentials alone without triggering MFA challenges.

### Log Source

CloudTrail

### Sample Event
