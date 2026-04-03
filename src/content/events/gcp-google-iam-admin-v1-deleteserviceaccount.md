---
title: google.iam.admin.v1.DeleteServiceAccount
description: Deletes a service account, disrupting workloads and applications that depend on it for authentication.
tactics:
  - impact
techniques:
  - T1531
csp: GCP
service: GCP - IAM
tags: ["GCP", "IAM"]
---

### Event

Deletes a service account, disrupting workloads and applications that depend on it for authentication.

### Security Context

- Deleting a service account immediately revokes all associated keys and tokens, breaking authentication for every workload, application, and CI/CD pipeline that depends on it.
- Adversaries delete service accounts to cause operational disruption, deny legitimate access during an incident, or cover tracks by removing the identity used in the attack.

### Log Source

Cloud Audit Logs

### Sample Event
