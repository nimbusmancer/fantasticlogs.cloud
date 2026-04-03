---
title: Microsoft.Compute/sshPublicKeys/write
description: Creates or updates an SSH public key resource in Azure, used to authenticate to Linux
  virtual machines.
tactics:
  - persistence
  - lateral-movement
techniques:
  - T1098.004
  - T1021.004
csp: Azure
service: Azure - Compute
tags: ["Azure", "Compute"]
---

### Event

Creates or updates an SSH public key resource in Azure, used to authenticate to Linux virtual machines.

### Security Context

- Creating long-lived access keys or credentials provides persistent access that survives password resets and session revocations.
- SSH-based lateral movement provides adversaries with interactive command-line access to other compute instances in the environment.

### Log Source

Azure Activity Log

### Sample Event
