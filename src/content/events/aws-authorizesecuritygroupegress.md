---
title: AuthorizeSecurityGroupEgress
description: Adds outbound rules to a VPC security group, permitting traffic from instances to
  specified destination IP ranges or security groups.
tactics:
  - defense-evasion
  - exfiltration
techniques:
  - T1562.007
  - T1048
csp: AWS
service: AWS - EC2
tags: ["AWS", "EC2"]
---

### Event

Adds outbound rules to a VPC security group, permitting traffic from instances to specified destination IP ranges or security groups.

### Security Context

- Modifying network security controls can open unauthorized access paths while removing evidence of the original restrictive configuration.
- Exfiltration through cloud services allows adversaries to extract data using legitimate APIs that may not trigger network-based alerts.

### Log Source

CloudTrail

### Sample Event
