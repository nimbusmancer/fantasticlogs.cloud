---
title: CreateOpenIDConnectProvider
description: Registers an OIDC identity provider with IAM, enabling federated access from external
  identity systems like GitHub Actions.
tactics:
  - persistence
  - privilege-escalation
techniques:
  - T1136.003
  - T1556
csp: AWS
service: AWS - IAM
tags: ["AWS", "IAM"]
---

### Event

Registers an OIDC identity provider with IAM, enabling federated access from external identity systems like GitHub Actions.

### Security Context

- Creating cloud accounts provides a durable backdoor that persists independently of any compromised user's credentials.
- Escalating privileges enables adversaries to access sensitive resources and perform administrative actions beyond their initial access level.

### Log Source

CloudTrail

### Sample Event
