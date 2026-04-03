---
title: Microsoft.Network-Networksecuritygroups-Delete
description: Deletes a network security group, removing network access controls from associated resources.
tactics:
  - defense-evasion
techniques:
  - T1562
csp: Azure
service: Azure - Network Security Group
tags: ["Azure", "Network Security Group"]
---

### Event

Deletes a network security group, removing network access controls from associated resources.

### Security Context

- Deleting a network security group removes all inbound and outbound traffic filtering rules from associated subnets and NICs, leaving resources exposed to unrestricted network access.
- Adversaries delete NSGs to remove network-level defenses, enabling direct access to previously protected resources or opening egress paths for data exfiltration.

### Log Source

Azure Activity Log

### Sample Event
