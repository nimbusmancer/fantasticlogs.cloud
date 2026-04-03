---
title: SendSSHPublicKey
description: Pushes a temporary SSH public key to an EC2 instance via EC2 Instance Connect, valid
  for 60 seconds.
tactics:
  - lateral-movement
  - persistence
techniques:
  - T1098.004
  - T1021.004
csp: AWS
service: AWS - EC2InstanceConnect
tags: ["AWS", "EC2InstanceConnect"]
---

### Event

Pushes a temporary SSH public key to an EC2 instance via EC2 Instance Connect, valid for 60 seconds.

### Security Context

- Creating long-lived access keys or credentials provides persistent access that survives password resets and session revocations.
- SSH-based lateral movement provides adversaries with interactive command-line access to other compute instances in the environment.

### Log Source

CloudTrail

### Sample Event
