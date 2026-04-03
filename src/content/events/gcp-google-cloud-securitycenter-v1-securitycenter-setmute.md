---
title: google.cloud.securitycenter.v1.SecurityCenter.SetMute
description: Mutes Security Command Center findings, suppressing security alerts from visibility.
tactics:
  - defense-evasion
techniques:
  - T1562.001
csp: GCP
service: GCP - Security Command Center
tags: ["GCP", "Security Command Center"]
---

### Event

Mutes Security Command Center findings, suppressing security alerts from visibility.

### Security Context

- Muting SCC findings removes them from the default active findings view, hiding evidence of misconfigurations, vulnerabilities, or active threats from security teams.
- Adversaries mute findings related to their activity to prevent detection and automated response workflows that trigger on SCC finding state changes.

### Log Source

Cloud Audit Logs

### Sample Event
