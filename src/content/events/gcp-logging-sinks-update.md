---
title: logging.sinks.update
description: Modifies a Cloud Logging sink's configuration, such as its destination or log filter
  criteria.
tactics:
  - defense-evasion
techniques:
  - T1562.008
csp: GCP
service: GCP - Cloud Logging
tags: ["GCP", "Cloud Logging"]
---

### Event

Modifies a Cloud Logging sink's configuration, such as its destination or log filter criteria.

### Security Context

- Deleting or modifying audit logs destroys forensic evidence and prevents security teams from reconstructing the attack timeline.

### Log Source

Cloud Audit Logs

### Sample Event
