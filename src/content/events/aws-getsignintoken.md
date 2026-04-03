---
title: GetSigninToken
description: Generates a sign-in token used to construct a federation URL for single sign-on to
  the AWS Management Console.
tactics:
  - credential-access
  - initial-access
  - lateral-movement
techniques:
  - T1528
csp: AWS
service: AWS - SignIn
tags: ["AWS", "SignIn"]
---

### Event

Generates a sign-in token used to construct a federation URL for single sign-on to the AWS Management Console.

### Security Context

- Stealing application access tokens allows adversaries to impersonate applications and access resources on behalf of legitimate service principals.
- Lateral movement techniques allow adversaries to expand their foothold by accessing additional systems and services within the environment.

### Log Source

CloudTrail

### Sample Event
