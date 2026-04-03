---
title: Microsoft.ContainerRegistry/registries/listCredentials/action
description: Lists the admin credentials for an Azure Container Registry, exposing the username
  and password for registry access.
tactics:
  - credential-access
  - discovery
techniques:
  - T1552
  - T1526
csp: Azure
service: Azure - Container Registry
tags: ["Azure", "Container Registry"]
---

### Event

Lists the admin credentials for an Azure Container Registry, exposing the username and password for registry access.

### Security Context

- Enumerating cloud resources helps adversaries map the environment to identify high-value targets, security controls, and potential pivot points.
- Accessing stored credentials or secrets can provide adversaries with keys to additional systems, enabling lateral movement and privilege escalation.

### Log Source

Azure Activity Log

### Sample Event
