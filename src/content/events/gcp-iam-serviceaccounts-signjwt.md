---
title: iam.serviceAccounts.signJwt
description: Signs a JWT on behalf of a service account via the IAM Credentials API, used for authentication
  or token exchange.
tactics:
  - credential-access
  - privilege-escalation
techniques:
  - T1528
  - T1078.004
csp: GCP
service: GCP - IAM
tags: ["GCP", "IAM"]
---

### Event

Signs a JWT on behalf of a service account via the IAM Credentials API, used for authentication or token exchange.

### Security Context

- Using valid cloud accounts allows adversaries to blend in with legitimate activity while accessing sensitive resources.
- Escalating privileges enables adversaries to access sensitive resources and perform administrative actions beyond their initial access level.
- Stealing application access tokens allows adversaries to impersonate applications and access resources on behalf of legitimate service principals.

### Log Source

Cloud Audit Logs

### Sample Event
