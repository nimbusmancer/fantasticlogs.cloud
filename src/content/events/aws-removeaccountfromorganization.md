---
title: RemoveAccountFromOrganization
description: Removes an AWS account from the organization, stripping it of SCP protections and centralized
  security controls.
tactics:
  - defense-evasion
techniques:
  - T1562
csp: AWS
service: AWS - Organizations
tags: ["AWS", "Organizations"]
---

### Event

Removes an AWS account from the organization, stripping it of SCP protections and centralized security controls.

### Security Context

- Removing an account from an AWS Organization immediately strips all Service Control Policies, disabling centralized guardrails and allowing unrestricted API access within the account.
- Adversaries with organization-level access remove accounts to operate without SCP restrictions, enabling actions that were previously denied such as disabling CloudTrail or creating public resources.

### Log Source

CloudTrail

### Sample Event
