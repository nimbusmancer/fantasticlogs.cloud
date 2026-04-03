---
title: DeactivateMFADevice
description: Deactivates an MFA device associated with an IAM user, removing the MFA requirement
  for their authentication.
tactics:
  - defense-evasion
techniques:
  - T1556.006
csp: AWS
service: AWS - IAM
tags: ["AWS", "IAM"]
---

### Event

Deactivates an MFA device associated with an IAM user, removing the MFA requirement for their authentication.

### Security Context

- Deactivating MFA weakens authentication controls, allowing password-only access to accounts that previously required a second factor.
- An adversary with access to an IAM user's credentials can deactivate MFA to maintain persistent access without needing the physical token or authenticator app.
- Correlate with subsequent console logins or API calls from the affected user to detect post-MFA-removal activity.

### Log Source

CloudTrail

### Sample Event
