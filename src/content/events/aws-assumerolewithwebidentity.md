---
title: AssumeRoleWithWebIdentity
description: Returns temporary credentials for a user authenticated via an OIDC identity provider
  (e.g., Cognito, Google) to assume an IAM role.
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

Returns temporary credentials for a user authenticated via an OIDC identity provider (e.g., Cognito, Google) to assume an IAM role.

### Security Context

- Compromised credentials or stolen tokens allow adversaries to operate as legitimate users, making detection significantly more difficult.
- Escalating privileges enables adversaries to access sensitive resources and perform administrative actions beyond their initial access level.
- Cross-account role assumption enables lateral movement between cloud accounts, potentially reaching production or sensitive environments.

### Log Source

CloudTrail

### Sample Event
