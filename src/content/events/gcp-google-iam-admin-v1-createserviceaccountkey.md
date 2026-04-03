---
title: google.iam.admin.v1.CreateServiceAccountKey
description: Creates a new key for a GCP service account, producing a JSON credentials file for
  programmatic authentication. This is the admin activity audit log format; see also iam.serviceAccountKeys.create
  for the data access format.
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

Creates a new key for a GCP service account, producing a JSON credentials file for programmatic authentication.

### Security Context

- Creating long-lived access keys or credentials provides persistent access that survives password resets and session revocations.
- Accessing credential stores is a high-priority adversary objective that can unlock access to additional services, accounts, and environments.

### Log Source

Cloud Audit Logs

### Sample Event
