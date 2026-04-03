---
title: generateAccessToken
description: Generates a short-lived OAuth2 access token for a service account, used for impersonation
  or workload federation. This is the admin activity audit log format; see also iam.serviceAccounts.getAccessToken
  for the data access format.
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

Generates a short-lived OAuth2 access token for a service account, used for impersonation or workload federation.

### Security Context

- Using valid cloud accounts allows adversaries to blend in with legitimate activity while accessing sensitive resources.
- Escalating privileges enables adversaries to access sensitive resources and perform administrative actions beyond their initial access level.
- Stealing application access tokens allows adversaries to impersonate applications and access resources on behalf of legitimate service principals.

### Log Source

Cloud Audit Logs

### Sample Event
