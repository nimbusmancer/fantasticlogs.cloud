---
title: google.ssh-serialport.v1.connect
description: Establishes a serial console connection to a Compute Engine VM, providing low-level
  instance access.
tactics:
  - lateral-movement
  - execution
techniques:
  - T1021.004
csp: GCP
service: GCP - SSH Serial Port
tags: ["GCP", "SSH Serial Port"]
---

### Event

Establishes a serial console connection to a Compute Engine VM, providing low-level instance access.

### Security Context

- Execution capabilities in cloud services can be abused to run malicious code, establish C2 channels, or perform reconnaissance.
- SSH-based lateral movement provides adversaries with interactive command-line access to other compute instances in the environment.

### Log Source

Cloud Audit Logs

### Sample Event
