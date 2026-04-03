---
title: ImportKeyPair
description: Imports an existing RSA or ED25519 public key into EC2 for use as a key pair when
  launching instances.
tactics:
  - persistence
  - lateral-movement
techniques:
  - T1098.004
csp: AWS
service: AWS - EC2
tags: ["AWS", "EC2"]
---

### Event

Imports an existing RSA or ED25519 public key into EC2 for use as a key pair when launching instances.

### Security Context

- Creating long-lived access keys or credentials provides persistent access that survives password resets and session revocations.
- Lateral movement techniques allow adversaries to expand their foothold by accessing additional systems and services within the environment.

### Log Source

CloudTrail

### Sample Event
