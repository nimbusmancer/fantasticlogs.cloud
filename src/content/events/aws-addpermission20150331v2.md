---
title: AddPermission20150331v2
description: Adds a permission to a Lambda function's resource-based policy, allowing specified
  principals to invoke the function.
tactics:
  - persistence
  - execution
techniques:
  - T1546
  - T1098
csp: AWS
service: AWS - Lambda
tags: ["AWS", "Lambda"]
---

### Event

Adds a permission to a Lambda function's resource-based policy, allowing specified principals to invoke the function.

### Security Context

- Adversaries attach overly permissive policies to maintain persistent, elevated access even after initial credentials are rotated.
- Serverless function invocation can be abused to execute arbitrary code within the cloud environment without provisioning persistent infrastructure.

### Log Source

CloudTrail

### Sample Event
