---
title: compute.firewalls.patch
description: Modifies an existing firewall rule in a GCP VPC network.
tactics:
  - defense-evasion
techniques:
  - T1562.007
csp: GCP
service: GCP - Compute Engine
tags: ["GCP", "Compute Engine"]
---

### Event

Modifies an existing firewall rule in a GCP VPC network.

### Security Context

- Modifying network security controls can open unauthorized access paths while removing evidence of the original restrictive configuration.

### Log Source

Cloud Audit Logs

### Sample Event
