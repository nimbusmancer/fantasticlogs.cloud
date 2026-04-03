---
title: Compute.instances.setMetadata
description: Sets or updates instance-level metadata on a Compute Engine VM, which can include
  SSH keys or startup scripts.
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

Sets or updates instance-level metadata on a Compute Engine VM, which can include SSH keys or startup scripts.

### Security Context

- Injecting SSH keys provides direct interactive access to compute instances, bypassing IAM authentication and most monitoring tools.
- Execution capabilities in cloud services can be abused to run malicious code, establish C2 channels, or perform reconnaissance.
- SSH-based lateral movement provides adversaries with interactive command-line access to other compute instances in the environment.

### Log Source

Cloud Audit Logs

### Sample Event
