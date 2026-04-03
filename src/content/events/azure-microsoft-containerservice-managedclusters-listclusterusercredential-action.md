---
title: Microsoft.ContainerService/managedClusters/listClusterUserCredential/action
description: Retrieves the user-level kubeconfig for an AKS cluster.
tactics:
  - credential-access
  - discovery
techniques:
  - T1552
  - T1526
csp: Azure
service: Azure - Container Service
tags: ["Azure", "Container Service"]
---

### Event

Retrieves the user-level kubeconfig for an AKS cluster.

### Security Context

- Enumerating cloud resources helps adversaries map the environment to identify high-value targets, security controls, and potential pivot points.
- Accessing stored credentials or secrets can provide adversaries with keys to additional systems, enabling lateral movement and privilege escalation.

### Log Source

Azure Activity Log

### Sample Event
