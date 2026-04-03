---
title: Microsoft.ContainerService/managedClusters/listClusterAdminCredential/action
description: Retrieves the cluster-admin kubeconfig for an AKS cluster, granting full administrative
  access to the cluster.
tactics:
  - credential-access
  - privilege-escalation
  - discovery
techniques:
  - T1552
  - T1526
csp: Azure
service: Azure - Container Service
tags: ["Azure", "Container Service"]
---

### Event

Retrieves the cluster-admin kubeconfig for an AKS cluster, granting full administrative access to the cluster.

### Security Context

- Escalating privileges enables adversaries to access sensitive resources and perform administrative actions beyond their initial access level.
- Enumerating cloud resources helps adversaries map the environment to identify high-value targets, security controls, and potential pivot points.
- Accessing stored credentials or secrets can provide adversaries with keys to additional systems, enabling lateral movement and privilege escalation.

### Log Source

Azure Activity Log

### Sample Event
