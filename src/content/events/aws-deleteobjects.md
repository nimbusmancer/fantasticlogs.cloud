---
title: DeleteObjects
description: Deletes multiple S3 objects in a single batch request, more efficient than individual
  delete operations.
tactics:
  - impact
techniques:
  - T1485
csp: AWS
service: AWS - S3
tags: ["AWS", "S3"]
---

### Event

Deletes multiple S3 objects in a single batch request, more efficient than individual delete operations.

### Security Context

- Destructive deletion of cloud resources can cause significant operational disruption, data loss, and extended recovery times.

### Log Source

CloudTrail

### Sample Event
