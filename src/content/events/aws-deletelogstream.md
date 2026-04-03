---
title: DeleteLogStream
description: Permanently deletes a log stream and all its events from within a CloudWatch Logs
  log group.
tactics:
  - defense-evasion
techniques:
  - T1562.008
csp: AWS
service: AWS - CloudWatchLogs
tags: ["AWS", "CloudWatchLogs"]
---

### Event

Permanently deletes a log stream and all its events from within a CloudWatch Logs log group.

### Security Context

- Deleting or modifying audit logs destroys forensic evidence and prevents security teams from reconstructing the attack timeline.

### Log Source

CloudTrail

### Sample Event
