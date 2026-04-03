---
title: PutTargets
description: Adds or updates targets for an EventBridge rule, defining which resources are invoked when
  the rule matches an event.
tactics:
  - persistence
techniques:
  - T1546
csp: AWS
service: AWS - EventBridge
tags: ["AWS", "EventBridge"]
---

### Event

Attaches execution targets to an EventBridge rule, connecting event triggers to attacker-controlled compute.

### Security Context

- Adding targets to an EventBridge rule completes the persistence chain by connecting event patterns to execution endpoints such as Lambda functions, ECS tasks, or cross-account event buses.
- This event is often paired with PutRule — an adversary creates a rule to match specific events and then attaches a target that executes their payload whenever the rule triggers.

### Log Source

CloudTrail

### Sample Event
