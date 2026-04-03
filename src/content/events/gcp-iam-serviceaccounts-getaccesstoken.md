---
title: iam.serviceAccounts.getAccessToken
description: Generates an OAuth2 access token for a service account via the IAM Credentials API,
  enabling service account impersonation. This is the data access audit log format; see also generateAccessToken
  for the admin activity format.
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

Generates an OAuth2 access token for a service account via the IAM Credentials API, enabling service account impersonation.

### Security Context

- Using valid cloud accounts allows adversaries to blend in with legitimate activity while accessing sensitive resources.
- Escalating privileges enables adversaries to access sensitive resources and perform administrative actions beyond their initial access level.
- Stealing application access tokens allows adversaries to impersonate applications and access resources on behalf of legitimate service principals.

### Log Source

Cloud Audit Logs

### Sample Event
