---
title: SendSerialConsoleSSHPublicKey
description: Pushes an SSH public key to an EC2 instance's serial console interface, enabling SSH
  access over the serial port.
tactics:
  - lateral-movement
  - execution
techniques:
  - T1098.004
  - T1021.004
csp: AWS
service: AWS - EC2InstanceConnect
tags: ["AWS", "EC2InstanceConnect"]
---

### Event

Pushes an SSH public key to an EC2 instance's serial console interface, enabling SSH access over the serial port.

### Security Context

- Creating long-lived access keys or credentials provides persistent access that survives password resets and session revocations.
- Execution capabilities in cloud services can be abused to run malicious code, establish C2 channels, or perform reconnaissance.
- SSH-based lateral movement provides adversaries with interactive command-line access to other compute instances in the environment.

### Log Source

CloudTrail

### Sample Event
