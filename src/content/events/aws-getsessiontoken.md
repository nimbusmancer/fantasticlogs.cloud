---
title: GetSessionToken
description: Returns temporary credentials for an IAM user, typically used to satisfy an MFA requirement
  for subsequent API calls.
tactics:
  - credential-access
  - privilege-escalation
techniques:
  - T1078.004
  - T1528
csp: AWS
service: AWS - STS
tags: ["AWS", "STS"]
---

### Event

Returns temporary credentials for an IAM user, typically used to satisfy an MFA requirement for subsequent API calls.

### Security Context

- Using valid cloud accounts allows adversaries to blend in with legitimate activity while accessing sensitive resources.
- Escalating privileges enables adversaries to access sensitive resources and perform administrative actions beyond their initial access level.
- Stealing application access tokens allows adversaries to impersonate applications and access resources on behalf of legitimate service principals.

### Log Source

CloudTrail

### Sample Event
