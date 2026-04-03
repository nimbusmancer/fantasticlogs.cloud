---
title: Add Federated Identity Credential
description: Adds a federated identity credential to an application, enabling secretless persistent access
  via workload identity federation.
tactics:
  - persistence
techniques:
  - T1098.001
csp: Azure
service: Azure - Microsoft Entra ID
tags: ["Azure", "Microsoft Entra ID"]
---

### Event

Adds a federated identity credential to an application, enabling secretless persistent access via workload identity federation.

### Security Context

- Federated identity credentials allow external identity providers to authenticate as the application without secrets, providing a stealthy persistence mechanism that bypasses credential rotation and monitoring of traditional client secrets.
- Adversaries add federated credentials pointing to attacker-controlled identity providers, enabling persistent access that does not generate the typical credential-based audit signals.

### Log Source

Entra ID Audit Logs

### Sample Event
