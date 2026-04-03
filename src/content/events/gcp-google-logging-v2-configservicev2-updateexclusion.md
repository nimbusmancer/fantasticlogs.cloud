---
title: google.logging.v2.ConfigServiceV2.UpdateExclusion
description: Modifies a logging exclusion filter to silently drop specific log entries, hiding ongoing
  attacker activity.
tactics:
  - defense-evasion
techniques:
  - T1562.008
csp: GCP
service: GCP - Cloud Logging
tags: ["GCP", "Cloud Logging"]
---

### Event

Modifies a logging exclusion filter to silently drop specific log entries, hiding ongoing attacker activity.

### Security Context

- Logging exclusion filters silently discard matching log entries before they reach storage or downstream sinks, making the excluded activity completely invisible to security monitoring and forensic analysis.
- Adversaries modify exclusion filters to suppress logs for specific API calls, service accounts, or resource types used in their attack, ensuring their ongoing activity generates no audit trail.

### Log Source

Cloud Audit Logs

### Sample Event
