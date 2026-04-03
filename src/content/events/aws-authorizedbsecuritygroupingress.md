---
title: AuthorizeDBSecurityGroupIngress
description: Adds inbound rules to an RDS DB security group, allowing specified IP ranges or EC2
  security groups to access the database.
tactics:
  - defense-evasion
techniques:
  - T1562.007
csp: AWS
service: AWS - RDS
tags: ["AWS", "RDS"]
---

### Event

Adds inbound rules to an RDS DB security group, allowing specified IP ranges or EC2 security groups to access the database.

### Security Context

- Modifying network security controls can open unauthorized access paths while removing evidence of the original restrictive configuration.

### Log Source

CloudTrail

### Sample Event
