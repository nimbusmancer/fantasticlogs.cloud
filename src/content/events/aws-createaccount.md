---
title: CreateAccount
description: Creates a new AWS account as a member of an AWS Organization under the management
  account.
tactics:
  - persistence
techniques:
  - T1136.003
csp: AWS
service: AWS - Organizations
tags: ["AWS", "Organizations"]
---

### Event

Creates a new AWS account as a member of an AWS Organization under the management account.

### Security Context

- Creating cloud accounts provides a durable backdoor that persists independently of any compromised user's credentials.

### Log Source

CloudTrail

### Sample Event
