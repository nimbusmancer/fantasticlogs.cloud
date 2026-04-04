---
title: Microsoft.Network/networkSecurityGroups/securityRules/write
description: Creates or updates a security rule in an Azure Network Security Group, controlling
  inbound or outbound traffic.
tactics:
  - defense-evasion
  - lateral-movement
techniques:
  - T1562.007
csp: Azure
service: Azure - Network Security Group
tags: ["Azure", "Network Security Group"]
---

### Event

Creates or updates a security rule in an Azure Network Security Group, controlling inbound or outbound traffic.

### Security Context

- Modifying network security controls can open unauthorized access paths while removing evidence of the original restrictive configuration.
- Lateral movement techniques allow adversaries to expand their foothold by accessing additional systems and services within the environment.

### Log Source

Azure Activity Log

### Sample Event
