---
title: compute.instances.setServiceAccount
description: Changes the service account attached to a Compute Engine instance, enabling privilege escalation
  via service account swap.
tactics:
  - privilege-escalation
techniques:
  - T1098
csp: GCP
service: GCP - Compute Engine
tags: ["GCP", "Compute Engine"]
---

### Event

Changes the service account attached to a Compute Engine instance, enabling privilege escalation via service account swap.

### Security Context

- Swapping the service account on a Compute Engine instance immediately changes the credentials available via the metadata server, granting the instance — and any attacker on it — the permissions of the new service account.
- This is a direct privilege escalation technique where an adversary replaces a low-privilege service account with a high-privilege one to access resources beyond their original scope.

### Log Source

Cloud Audit Logs

### Sample Event
