---
title: Microsoft.Security-Autoprovisioningsettings-Write
description: Modifies auto-provisioning settings, potentially disabling automatic deployment of security
  monitoring agents.
tactics:
  - defense-evasion
techniques:
  - T1562.001
csp: Azure
service: Azure - Microsoft Defender for Cloud
tags: ["Azure", "Microsoft Defender for Cloud"]
---

### Event

Modifies auto-provisioning settings, potentially disabling automatic deployment of security monitoring agents.

### Security Context

- Auto-provisioning automatically installs security monitoring agents on new and existing resources; disabling it creates a blind spot where new workloads deploy without security monitoring.
- Adversaries disable auto-provisioning to ensure that newly created resources used in their attack are not instrumented with monitoring agents that would detect malicious activity.

### Log Source

Azure Activity Log

### Sample Event
