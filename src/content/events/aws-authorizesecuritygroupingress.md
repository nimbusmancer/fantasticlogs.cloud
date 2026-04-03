---
title: AuthorizeSecurityGroupIngress
description: Adds inbound rules to a VPC security group, permitting traffic from specified IP ranges
  or security groups to reach instances.
tactics:
  - defense-evasion
  - initial-access
techniques:
  - T1562.007
csp: AWS
service: AWS - EC2
tags: ["AWS", "EC2"]
---

### Event

Adds inbound rules to a VPC security group, permitting traffic from specified IP ranges or security groups to reach instances.

### Security Context

- Modifying network security controls can open unauthorized access paths while removing evidence of the original restrictive configuration.

### Log Source

CloudTrail

### Sample Event
