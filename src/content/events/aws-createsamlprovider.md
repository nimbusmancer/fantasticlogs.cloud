---
title: CreateSAMLProvider
description: Registers a SAML 2.0 identity provider metadata document with IAM, enabling federated
  authentication via SAML.
tactics:
  - persistence
  - privilege-escalation
techniques:
  - T1556
  - T1136.003
csp: AWS
service: AWS - IAM
tags: ["AWS", "IAM"]
---

### Event

Registers a SAML 2.0 identity provider metadata document with IAM, enabling federated authentication via SAML.

### Security Context

- Creating cloud accounts provides a durable backdoor that persists independently of any compromised user's credentials.
- Escalating privileges enables adversaries to access sensitive resources and perform administrative actions beyond their initial access level.

### Log Source

CloudTrail

### Sample Event
