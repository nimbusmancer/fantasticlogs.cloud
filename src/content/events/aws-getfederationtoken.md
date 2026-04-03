---
title: GetFederationToken
description: Returns temporary security credentials for a federated user, optionally scoped to
  an inline IAM policy.
tactics:
  - credential-access
  - privilege-escalation
  - initial-access
techniques:
  - T1528
  - T1078.004
csp: AWS
service: AWS - STS
tags: ["AWS", "STS"]
---

### Event

Returns temporary security credentials for a federated user, optionally scoped to an inline IAM policy.

### Security Context

- Using valid cloud accounts allows adversaries to blend in with legitimate activity while accessing sensitive resources.
- Escalating privileges enables adversaries to access sensitive resources and perform administrative actions beyond their initial access level.
- Stealing application access tokens allows adversaries to impersonate applications and access resources on behalf of legitimate service principals.

### Log Source

CloudTrail

### Sample Event
