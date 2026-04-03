---
title: CreateAssociation
description: Creates an SSM State Manager association, binding a document to instances for persistent
  or scheduled command execution.
tactics:
  - persistence
techniques:
  - T1053
csp: AWS
service: AWS - SSM
tags: ["AWS", "SSM"]
---

### Event

Creates an SSM State Manager association, binding a document to instances for persistent or scheduled command execution.

### Security Context

- SSM associations execute documents on a schedule or on instance state changes, providing a durable persistence mechanism that survives instance reboots and re-deployments.
- Adversaries abuse State Manager associations to maintain command execution across fleets of instances without needing direct network access.

### Log Source

CloudTrail

### Sample Event
