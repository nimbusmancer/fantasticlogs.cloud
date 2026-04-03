---
title: DeleteNetworkAclEntry
description: Removes a rule from a Network ACL, modifying traffic filtering for the associated
  VPC subnet.
tactics:
  - defense-evasion
techniques:
  - T1562.007
csp: AWS
service: AWS - EC2
tags: ["AWS", "EC2"]
---

### Event

Removes a rule from a Network ACL, modifying traffic filtering for the associated VPC subnet.

### Security Context

- Modifying network security controls can open unauthorized access paths while removing evidence of the original restrictive configuration.

### Log Source

CloudTrail

### Sample Event
