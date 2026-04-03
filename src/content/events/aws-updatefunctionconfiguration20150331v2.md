---
title: UpdateFunctionConfiguration20150331v2
description: Updates Lambda function configuration including environment variables, IAM role, or layers
  — used to inject credentials or swap execution context.
tactics:
  - persistence
  - execution
techniques:
  - T1525
  - T1059
csp: AWS
service: AWS - Lambda
tags: ["AWS", "Lambda"]
---

### Event

Updates Lambda function configuration including environment variables, IAM role, or layers — used to inject credentials or swap execution context.

### Security Context

- Modifying a Lambda function's configuration can change its execution role to a more privileged one, inject malicious environment variables, or add compromised layers — all without altering the function's code.
- Adversaries use configuration updates to implant persistent backdoors by swapping the IAM role for elevated access or injecting layer code that executes alongside the legitimate function on every invocation.

### Log Source

CloudTrail

### Sample Event
