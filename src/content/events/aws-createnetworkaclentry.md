---
title: CreateNetworkAclEntry
description: Adds an allow or deny rule to a Network ACL, controlling traffic entering or leaving
  a specific VPC subnet.
tactics:
  - defense-evasion
techniques:
  - T1562.007
csp: AWS
service: AWS - EC2
tags: ["AWS", "EC2"]
---

### Event

Adds an allow or deny rule to a Network ACL, controlling traffic entering or leaving a specific VPC subnet.

### Security Context

- Modifying network security controls can open unauthorized access paths while removing evidence of the original restrictive configuration.

### Log Source

CloudTrail

### Sample Event
