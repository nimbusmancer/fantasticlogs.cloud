---
title: DeleteTrail
description: Permanently deletes a CloudTrail trail, stopping API activity logging for that trail
  configuration.
tactics:
  - defense-evasion
techniques:
  - T1562.008
csp: AWS
service: AWS - CloudTrail
tags: ["AWS", "CloudTrail"]
---

### Event

Permanently deletes a CloudTrail trail, stopping API activity logging for that trail configuration.

### Security Context

- Deleting or modifying audit logs destroys forensic evidence and prevents security teams from reconstructing the attack timeline.

### Log Source

CloudTrail

### Sample Event
