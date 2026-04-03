---
title: UpdateTrail
description: Modifies the configuration of an existing CloudTrail trail, such as its S3 bucket,
  log validation, or multi-region settings.
tactics:
  - defense-evasion
techniques:
  - T1562.008
csp: AWS
service: AWS - CloudTrail
tags: ["AWS", "CloudTrail"]
---

### Event

Modifies the configuration of an existing CloudTrail trail, such as its S3 bucket, log validation, or multi-region settings.

### Security Context

- Deleting or modifying audit logs destroys forensic evidence and prevents security teams from reconstructing the attack timeline.

### Log Source

CloudTrail

### Sample Event
