---
title: DeleteEventDataStore
description: Deletes a CloudTrail Lake event data store, destroying stored forensic evidence and audit
  logs.
tactics:
  - defense-evasion
techniques:
  - T1562.008
csp: AWS
service: AWS - CloudTrail
tags: ["AWS", "CloudTrail"]
---

### Event

Deletes a CloudTrail Lake event data store, destroying stored forensic evidence and audit logs.

### Security Context

- CloudTrail Lake stores long-term audit data used for forensic investigations; deleting an event data store destroys historical evidence of attacker activity that cannot be recovered.
- This is a high-severity defense evasion action that indicates an adversary is actively attempting to cover their tracks after completing their objectives.

### Log Source

CloudTrail

### Sample Event
