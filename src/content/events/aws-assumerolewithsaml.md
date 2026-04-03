---
title: AssumeRoleWithSAML
description: Returns temporary credentials for a SAML-authenticated user to assume an IAM role,
  used in federated SSO scenarios.
tactics:
  - initial-access
  - privilege-escalation
  - lateral-movement
techniques:
  - T1078.004
csp: AWS
service: AWS - STS
tags: ["AWS", "STS"]
---

### Event

Returns temporary credentials for a SAML-authenticated user to assume an IAM role, used in federated SSO scenarios.

### Security Context

- Compromised credentials or stolen tokens allow adversaries to operate as legitimate users, making detection significantly more difficult.
- Escalating privileges enables adversaries to access sensitive resources and perform administrative actions beyond their initial access level.
- Cross-account role assumption enables lateral movement between cloud accounts, potentially reaching production or sensitive environments.

### Log Source

CloudTrail

### Sample Event
