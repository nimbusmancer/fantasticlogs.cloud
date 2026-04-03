---
title: UpdateFunctionCode20150331v2
description: Updates the code of an existing Lambda function with a new deployment package or container
  image URI.
tactics:
  - persistence
  - execution
techniques:
  - T1059
  - T1546
csp: AWS
service: AWS - Lambda
tags: ["AWS", "Lambda"]
---

### Event

Updates the code of an existing Lambda function with a new deployment package or container image URI.

### Security Context

- Serverless function invocation can be abused to execute arbitrary code within the cloud environment without provisioning persistent infrastructure.

### Log Source

CloudTrail

### Sample Event
