---
title: GetAuthorizationToken
description: Retrieves an ECR authorization token for Docker image operations, seen in container escape
  and lateral movement chains.
tactics:
  - credential-access
techniques:
  - T1552
csp: AWS
service: AWS - ECR
tags: ["AWS", "ECR"]
---

### Event

Retrieves an ECR authorization token for Docker image operations, seen in container escape and lateral movement chains.

### Security Context

- ECR authorization tokens provide temporary Docker registry credentials that can be used to pull or push container images, potentially exposing proprietary code and configuration secrets embedded in images.
- This event is frequently observed in container escape scenarios where compromised workloads retrieve ECR tokens via the instance metadata service to access container registries.

### Log Source

CloudTrail

### Sample Event
