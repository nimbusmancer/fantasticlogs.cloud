---
title: CreateServiceLinkedRole
description: Creates a service-linked IAM role that allows an AWS service to perform actions on your behalf.
tactics:
  - privilege-escalation
techniques:
  - T1098
csp: AWS
service: AWS - IAM
tags: ["AWS", "IAM"]
---

### Event

Creates a service-linked IAM role that allows an AWS service to perform actions on your behalf.

### Security Context

- Service-linked roles are managed by AWS services and have predefined permissions that may exceed what an attacker could create through standard IAM role creation, enabling indirect privilege escalation.
- Adversaries with iam:CreateServiceLinkedRole can instantiate roles for services that carry broad permissions, potentially bypassing permission boundaries and SCPs.

### Log Source

CloudTrail

### Sample Event
