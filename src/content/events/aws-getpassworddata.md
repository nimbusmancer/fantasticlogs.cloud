---
title: GetPasswordData
description: Retrieves the encrypted Windows administrator password for a newly launched EC2 Windows
  instance.
tactics:
  - credential-access
techniques:
  - T1552
  - T1555
csp: AWS
service: AWS - EC2
tags: ["AWS", "EC2"]
---

### Event

Retrieves the encrypted Windows administrator password for a newly launched EC2 Windows instance.

### Security Context

- Accessing stored credentials or secrets can provide adversaries with keys to additional systems, enabling lateral movement and privilege escalation.

### Log Source

CloudTrail

### Sample Event
