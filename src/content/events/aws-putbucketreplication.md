---
title: PutBucketReplication
description: Enables replication for an S3 bucket, automatically copying objects to a destination
  bucket in the same or another region.
tactics:
  - exfiltration
techniques:
  - T1537
csp: AWS
service: AWS - S3
tags: ["AWS", "S3"]
---

### Event

Enables replication for an S3 bucket, automatically copying objects to a destination bucket in the same or another region.

### Security Context

- Transferring data to external cloud accounts or regions can bypass network-based data loss prevention controls and exfiltrate large volumes of data.

### Log Source

CloudTrail

### Sample Event
