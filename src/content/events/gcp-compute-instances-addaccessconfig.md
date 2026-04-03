---
title: compute.instances.addAccessConfig
description: Adds an external IP access configuration to an instance, exposing an internal resource to
  the internet.
tactics:
  - initial-access
techniques:
  - T1190
csp: GCP
service: GCP - Compute Engine
tags: ["GCP", "Compute Engine"]
---

### Event

Adds an external IP access configuration to an instance, exposing an internal resource to the internet.

### Security Context

- Adding an external IP to an instance that was previously internal-only exposes it directly to the internet, creating an entry point that bypasses perimeter security controls.
- Adversaries add access configs to pivot from a compromised internal instance to an internet-facing one, enabling inbound access from external infrastructure or outbound data exfiltration.

### Log Source

Cloud Audit Logs

### Sample Event
