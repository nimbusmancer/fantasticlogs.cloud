---
title: "PasswordRecoveryRequested"
description: "An IAM user has initiated a password reset a password"
tactics: ["initial-access"]
csp: "AWS"
service: "AWS - STS"
tags: ["AWS", "STS", "IAM"]
---

## Overview
This CloudTrail event indicates that a user, or potentially a malicious actor, has initiated the process to reset a password for an AWS root user or an IAM user

## Cloud Service
AWS - STS

## Log Source
AWS CloudTrail

## Detection
- Suspicious and unexpected password recovery requests
- Multiple password receovery requests originating from the same IP address
- Password recovery request initiated for the root user

## Reference
- [Reset a lost or forgotten root user password](https://docs.aws.amazon.com/IAM/latest/UserGuide/reset-root-password.html)