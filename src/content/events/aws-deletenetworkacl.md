---
title: DeleteNetworkAcl
description: Deletes a Network ACL from a VPC; the default NACL cannot be deleted.
tactics:
  - defense-evasion
techniques:
  - T1562.007
csp: AWS
service: AWS - EC2
tags: ["AWS", "EC2"]
---

### Event

Deletes a Network ACL from a VPC; the default NACL cannot be deleted.

### Security Context

- Modifying network security controls can open unauthorized access paths while removing evidence of the original restrictive configuration.

### Log Source

CloudTrail

### Sample Event
