---
title: Microsoft.Containerservice/Managedclusters/Runcommand/Action
description: Executes a command against an AKS cluster's Kubernetes API without requiring direct
  network connectivity to the API server.
tactics:
  - execution
  - lateral-movement
techniques:
  - T1651
  - T1059
  - T1021
csp: Azure
service: Azure - AKS
tags: ["Azure", "AKS"]
---

### Event

Executes a command against an AKS cluster's Kubernetes API without requiring direct network connectivity to the API server.

### Security Context

- Remote command execution services provide adversaries with direct OS-level access to managed instances, often without requiring SSH or RDP.
- Using remote services for lateral movement allows adversaries to pivot between systems while leveraging legitimate access mechanisms.

### Log Source

Azure Activity Log

### Sample Event
