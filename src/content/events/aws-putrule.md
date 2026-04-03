---
title: PutRule
description: Creates an EventBridge rule that triggers on specific events, used for persistent execution
  of Lambda or other targets.
tactics:
  - persistence
techniques:
  - T1546
csp: AWS
service: AWS - EventBridge
tags: ["AWS", "EventBridge"]
---

### Event

Creates an EventBridge rule that triggers on specific events, used for persistent execution of Lambda or other targets.

### Security Context

- EventBridge rules provide event-driven persistence by automatically invoking targets like Lambda functions, Step Functions, or SNS topics whenever matching events occur in the account.
- Adversaries create rules that trigger on common API calls to maintain execution hooks that are difficult to detect and survive standard incident response actions like credential rotation.

### Log Source

CloudTrail

### Sample Event
