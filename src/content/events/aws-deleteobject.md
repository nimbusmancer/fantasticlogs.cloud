---
title: DeleteObject
description: Deletes a single object from an S3 bucket; with versioning enabled, a delete marker
  is created instead.
tactics:
  - impact
techniques:
  - T1485
csp: AWS
service: AWS - S3
tags: ["AWS", "S3"]
---

### Event

Deletes a single object from an S3 bucket; with versioning enabled, a delete marker is created instead.

### Security Context

- Destructive deletion of cloud resources can cause significant operational disruption, data loss, and extended recovery times.

### Log Source

CloudTrail

### Sample Event
