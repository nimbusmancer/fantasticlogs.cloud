---
title: CreateStack
description: Creates a CloudFormation stack by provisioning AWS resources defined in a specified
  template.
tactics:
  - execution
  - persistence
techniques:
  - T1072
  - T1059
csp: AWS
service: AWS - CloudFormation
tags: ["AWS", "CloudFormation"]
---

### Event

Creates a CloudFormation stack by provisioning AWS resources defined in a specified template.

### Security Context

- Infrastructure-as-code deployments can be abused to provision malicious resources or modify existing configurations at scale.

### Log Source

CloudTrail

### Sample Event
