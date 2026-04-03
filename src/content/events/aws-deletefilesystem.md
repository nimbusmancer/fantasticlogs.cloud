---
title: DeleteFileSystem
description: Permanently deletes an EFS file system and all its data; all mount targets must be
  deleted first.
tactics:
  - impact
techniques:
  - T1485
csp: AWS
service: AWS - elasticfilesystem
tags: ["AWS", "elasticfilesystem"]
---

### Event

Permanently deletes an EFS file system and all its data; all mount targets must be deleted first.

### Security Context

- Destructive deletion of cloud resources can cause significant operational disruption, data loss, and extended recovery times.

### Log Source

CloudTrail

### Sample Event
