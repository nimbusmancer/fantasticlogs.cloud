---
title: AddUserToGroup
description: Adds an IAM user to a specified group, granting the user all permissions attached
  to that group.
tactics:
  - persistence
  - privilege-escalation
techniques:
  - T1098
csp: AWS
service: AWS - IAM
tags: ["AWS", "IAM"]
---

### Event

Adds an IAM user to a specified group, granting the user all permissions attached to that group.

### Security Context

- Adding users to privileged groups is a common persistence technique that grants broad permissions while appearing as routine administration.

### Log Source

CloudTrail

### Sample Event
