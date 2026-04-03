---
title: iam.serviceAccountKeys.create
description: Creates a new key for a GCP service account, generating credentials for external services
  to authenticate as the account. This is the data access audit log format; see also google.iam.admin.v1.CreateServiceAccountKey
  for the admin activity format.
tactics:
  - persistence
  - credential-access
techniques:
  - T1098.001
csp: GCP
service: GCP - IAM
tags: ["GCP", "IAM"]
---

### Event

Creates a new key for a GCP service account, generating credentials for external services to authenticate as the account.

### Security Context

- Creating long-lived access keys or credentials provides persistent access that survives password resets and session revocations.
- Accessing credential stores is a high-priority adversary objective that can unlock access to additional services, accounts, and environments.

### Log Source

Cloud Audit Logs

### Sample Event
