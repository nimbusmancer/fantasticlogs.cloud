---
title: DeleteLogGroup
description: Permanently deletes a CloudWatch Logs log group and all its log streams and stored
  data.
tactics:
  - defense-evasion
techniques:
  - T1562.008
csp: AWS
service: AWS - CloudWatchLogs
tags: ["AWS", "CloudWatchLogs"]
---

### Event

Permanently deletes a CloudWatch Logs log group and all its log streams and stored data.

### Security Context

- Deleting or modifying audit logs destroys forensic evidence and prevents security teams from reconstructing the attack timeline.

### Log Source

CloudTrail

### Sample Event
