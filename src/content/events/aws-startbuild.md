---
title: StartBuild
description: Starts a CodeBuild build, executing arbitrary code with the build project's IAM role credentials.
tactics:
  - execution
techniques:
  - T1059
csp: AWS
service: AWS - CodeBuild
tags: ["AWS", "CodeBuild"]
---

### Event

Starts a CodeBuild build, executing arbitrary code with the build project's IAM role credentials.

### Security Context

- CodeBuild executes buildspec commands with the full permissions of the build project's IAM role, allowing an attacker to run arbitrary code with potentially elevated privileges in an isolated compute environment.
- Adversaries abuse CodeBuild to execute commands, exfiltrate credentials from the build environment, or pivot to other services using the build role's permissions without leaving traces on production instances.

### Log Source

CloudTrail

### Sample Event
