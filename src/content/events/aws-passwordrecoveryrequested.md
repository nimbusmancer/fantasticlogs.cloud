---
title: PasswordRecoveryRequested
description: Records a request to recover or reset the AWS account root user password via the password
  reset process.
tactics:
  - initial-access
  - credential-access
techniques:
  - T1078.004
csp: AWS
service: AWS - SignIn
tags: ["AWS", "SignIn"]
---

### Event

Records a request to recover or reset the AWS account root user password via the password reset process.

### Security Context

- Accessing credential stores is a high-priority adversary objective that can unlock access to additional services, accounts, and environments.

### Log Source

CloudTrail

### Sample Event
