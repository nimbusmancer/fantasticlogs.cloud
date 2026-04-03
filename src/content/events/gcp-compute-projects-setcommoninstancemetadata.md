---
title: compute.projects.setCommonInstanceMetadata
description: Sets project-wide Compute Engine metadata, applied to all instances and commonly used
  to manage SSH keys.
tactics:
  - persistence
  - execution
  - lateral-movement
techniques:
  - T1098.004
  - T1021.004
csp: GCP
service: GCP - Compute Engine
tags: ["GCP", "Compute Engine"]
---

### Event

Sets project-wide Compute Engine metadata, applied to all instances and commonly used to manage SSH keys.

### Security Context

- Injecting SSH keys provides direct interactive access to compute instances, bypassing IAM authentication and most monitoring tools.
- Execution capabilities in cloud services can be abused to run malicious code, establish C2 channels, or perform reconnaissance.
- SSH-based lateral movement provides adversaries with interactive command-line access to other compute instances in the environment.

### Log Source

Cloud Audit Logs

### Sample Event
