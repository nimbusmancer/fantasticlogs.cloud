---
title: UpdateLoginProfile
description: Updates the console login password for an IAM user.
tactics:
  - persistence
  - impact
  - credential-access
techniques:
  - T1098
  - T1531
csp: AWS
service: AWS - IAM
tags: ["AWS", "IAM"]
---

### Event

Updates the console login password for an IAM user.

### Security Context

- Account manipulation is a primary persistence technique, allowing adversaries to maintain access through modified permissions or credentials.
- Credential harvesting enables adversaries to expand their access by obtaining authentication material for additional services and accounts.
- Actions that disrupt cloud services can have cascading effects on dependent systems and business operations.

### Log Source

CloudTrail

### Sample Event
