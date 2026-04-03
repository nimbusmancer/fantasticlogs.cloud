---
title: Microsoft.Web/sites/host/listKeys/action
description: Lists the host keys for an Azure App Service or Azure Functions app, exposing function-level
  and master access keys.
tactics:
  - credential-access
  - discovery
techniques:
  - T1552
  - T1526
csp: Azure
service: Azure - Web
tags: ["Azure", "Web"]
---

### Event

Lists the host keys for an Azure App Service or Azure Functions app, exposing function-level and master access keys.

### Security Context

- Enumerating cloud resources helps adversaries map the environment to identify high-value targets, security controls, and potential pivot points.
- Accessing stored credentials or secrets can provide adversaries with keys to additional systems, enabling lateral movement and privilege escalation.

### Log Source

Azure Activity Log

### Sample Event
