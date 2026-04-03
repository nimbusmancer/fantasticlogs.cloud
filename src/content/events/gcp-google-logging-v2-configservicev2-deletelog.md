---
title: google.logging.v2.ConfigServiceV2.DeleteLog
description: Deletes log entries from Cloud Logging, destroying forensic evidence of attacker activity.
tactics:
  - defense-evasion
techniques:
  - T1070.002
csp: GCP
service: GCP - Cloud Logging
tags: ["GCP", "Cloud Logging"]
---

### Event

Deletes log entries from Cloud Logging, destroying forensic evidence of attacker activity.

### Security Context

- Deleting logs permanently removes audit records that document API calls, authentication events, and resource changes — eliminating the primary forensic evidence trail in GCP.
- Adversaries delete logs to destroy evidence of their activity, making incident investigation and scope assessment significantly more difficult for defenders.

### Log Source

Cloud Audit Logs

### Sample Event
