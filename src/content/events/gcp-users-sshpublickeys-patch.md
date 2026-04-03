---
title: users.sshPublicKeys.patch
description: Updates an existing SSH public key in a user's GCP OS Login profile.
tactics:
  - persistence
  - lateral-movement
techniques:
  - T1098.004
  - T1021.004
csp: GCP
service: GCP - OS Login
tags: ["GCP", "OS Login"]
---

### Event

Updates an existing SSH public key in a user's GCP OS Login profile.

### Security Context

- Creating long-lived access keys or credentials provides persistent access that survives password resets and session revocations.
- SSH-based lateral movement provides adversaries with interactive command-line access to other compute instances in the environment.

### Log Source

Cloud Audit Logs

### Sample Event
