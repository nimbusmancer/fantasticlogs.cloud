---
title: Microsoft.Network/virtualNetworks/virtualNetworkPeerings/write
description: Creates or modifies a virtual network peering, enabling network connectivity for lateral
  movement across VNets.
tactics:
  - lateral-movement
techniques:
  - T1599
csp: Azure
service: Azure - Network
tags: ["Azure", "Network"]
---

### Event

Creates or modifies a virtual network peering, enabling network connectivity for lateral movement across VNets.

### Security Context

- Virtual network peering creates direct network connectivity between VNets, bypassing internet routing and enabling traffic flow between previously isolated network segments.
- Adversaries create peering connections to bridge into isolated VNets containing sensitive workloads, databases, or management infrastructure that were intentionally segmented from the compromised network.

### Log Source

Azure Activity Log

### Sample Event
