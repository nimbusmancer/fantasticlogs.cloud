---
title: Microsoft.AppConfiguration/configurationStores/listKeys/action
description: Lists the access keys for an Azure App Configuration store, exposing credentials used
  to read or write configuration data.
tactics:
  - credential-access
  - discovery
techniques:
  - T1552
  - T1526
csp: Azure
service: Azure - App Configuration
tags: ["Azure", "App Configuration"]
---

### Event

Lists the access keys for an Azure App Configuration store, exposing credentials used to read or write configuration data.

### Security Context

- Enumerating cloud resources helps adversaries map the environment to identify high-value targets, security controls, and potential pivot points.
- Accessing stored credentials or secrets can provide adversaries with keys to additional systems, enabling lateral movement and privilege escalation.

### Log Source

Azure Activity Log

### Sample Event
