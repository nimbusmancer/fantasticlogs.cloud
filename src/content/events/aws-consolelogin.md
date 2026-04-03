---
title: ConsoleLogin
description: Records a sign-in attempt to the AWS Management Console, capturing success or failure
  status and whether MFA was used.
tactics:
  - initial-access
techniques:
  - T1078.004
csp: AWS
service: AWS - SignIn
tags: ["AWS", "SignIn"]
---

### Event

Records a sign-in attempt to the AWS Management Console, capturing success or failure status and whether MFA was used.

### Security Context

- Compromised credentials or stolen tokens allow adversaries to operate as legitimate users, making detection significantly more difficult.

### Log Source

CloudTrail

### Sample Event
