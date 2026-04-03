---
title: Microsoft.ServiceBus/namespaces/authorizationRules/listKeys/action
description: Lists the access keys for an Azure Service Bus namespace authorization rule, exposing
  connection strings for messaging.
tactics:
  - credential-access
  - discovery
techniques:
  - T1552
  - T1526
csp: Azure
service: Azure - Service Bus
tags: ["Azure", "Service Bus"]
---

### Event

Lists the access keys for an Azure Service Bus namespace authorization rule, exposing connection strings for messaging.

### Security Context

- Enumerating cloud resources helps adversaries map the environment to identify high-value targets, security controls, and potential pivot points.
- Accessing stored credentials or secrets can provide adversaries with keys to additional systems, enabling lateral movement and privilege escalation.

### Log Source

Azure Activity Log

### Sample Event
