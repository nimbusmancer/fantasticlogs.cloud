---
title: CreateKeyPair
description: Creates an EC2 key pair and returns the private key material, used for SSH authentication
  to EC2 instances.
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

Creates an EC2 key pair and returns the private key material, used for SSH authentication to EC2 instances.

### Security Context

- Creating long-lived access keys or credentials provides persistent access that survives password resets and session revocations.
- Lateral movement techniques allow adversaries to expand their foothold by accessing additional systems and services within the environment.

### Log Source

CloudTrail

### Sample Event
