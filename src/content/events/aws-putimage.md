---
title: PutImage
description: Pushes a container image to ECR, potentially introducing backdoored images into the deployment
  pipeline.
tactics:
  - persistence
techniques:
  - T1525
csp: AWS
service: AWS - ECR
tags: ["AWS", "ECR"]
---

### Event

Pushes a container image to ECR, potentially introducing backdoored images into the deployment pipeline.

### Security Context

- Pushing a malicious container image to ECR can compromise all downstream workloads that pull from the repository, providing persistent code execution across the deployment pipeline.
- Adversaries implant backdoored images that appear legitimate but contain reverse shells, credential harvesters, or cryptominers that activate at runtime.

### Log Source

CloudTrail

### Sample Event
