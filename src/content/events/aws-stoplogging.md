---
title: StopLogging
description: Stops logging API activity for a CloudTrail trail, disabling audit log collection
  for that trail.
tactics:
  - defense-evasion
techniques:
  - T1562.008
csp: AWS
service: AWS - CloudTrail
tags: ["AWS", "CloudTrail"]
---

### Event

Stops logging API activity for a CloudTrail trail, disabling audit log collection for that trail.

### Security Context

- Deleting or modifying audit logs destroys forensic evidence and prevents security teams from reconstructing the attack timeline.

### Log Source

CloudTrail

### Sample Event
