---
title: ModifyImageAttribute
description: Modifies attributes of an AMI, such as making it public or sharing it with specific
  AWS accounts.
tactics:
  - defense-evasion
  - exfiltration
  - collection
techniques:
  - T1562
  - T1578
  - T1537
csp: AWS
service: AWS - EC2
tags: ["AWS", "EC2"]
---

### Event

Modifies attributes of an AMI, such as making it public or sharing it with specific AWS accounts.

### Security Context

- Impairing defenses allows adversaries to operate freely by removing security controls that would otherwise detect or block their activity.
- Creating or accessing snapshots and images can expose full disk contents, including credentials, application data, and configuration secrets.
- Transferring data to external cloud accounts or regions can bypass network-based data loss prevention controls and exfiltrate large volumes of data.

### Log Source

CloudTrail

### Sample Event
