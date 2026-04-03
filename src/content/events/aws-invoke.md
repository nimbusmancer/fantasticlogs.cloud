---
title: Invoke
description: Invokes a Lambda function synchronously or asynchronously, triggering its execution
  with an optional input payload.
tactics:
  - execution
techniques:
  - T1648
  - T1059
csp: AWS
service: AWS - Lambda
tags: ["AWS", "Lambda"]
---

### Event

Invokes a Lambda function synchronously or asynchronously, triggering its execution with an optional input payload.

### Security Context

- Serverless function invocation can be abused to execute arbitrary code within the cloud environment without provisioning persistent infrastructure.

### Log Source

CloudTrail

### Sample Event
