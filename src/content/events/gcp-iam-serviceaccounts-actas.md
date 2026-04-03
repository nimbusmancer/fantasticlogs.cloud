---
title: iam.serviceAccounts.actAs
description: Records use of the actAs permission, where one identity impersonates and acts on behalf
  of a GCP service account.
tactics:
  - privilege-escalation
  - lateral-movement
techniques:
  - T1548
  - T1078.004
csp: GCP
service: GCP - IAM
tags: ["GCP", "IAM"]
---

### Event

Records use of the actAs permission, where one identity impersonates and acts on behalf of a GCP service account.

### Security Context

- Using valid cloud accounts allows adversaries to blend in with legitimate activity while accessing sensitive resources.
- Abusing elevation control mechanisms allows adversaries to bypass intended access restrictions and operate with higher privileges.
- Lateral movement techniques allow adversaries to expand their foothold by accessing additional systems and services within the environment.

### Log Source

Cloud Audit Logs

### Sample Event
