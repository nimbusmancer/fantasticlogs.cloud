---
title: logging.sinks.delete
description: Deletes a Cloud Logging sink that was routing log entries to a destination such as
  Cloud Storage or BigQuery.
tactics:
  - defense-evasion
techniques:
  - T1562.008
csp: GCP
service: GCP - Cloud Logging
tags: ["GCP", "Cloud Logging"]
---

### Event

Deletes a Cloud Logging sink that was routing log entries to a destination such as Cloud Storage or BigQuery.

### Security Context

- Deleting or modifying audit logs destroys forensic evidence and prevents security teams from reconstructing the attack timeline.

### Log Source

Cloud Audit Logs

### Sample Event
