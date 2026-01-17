---
title: "PutUserPolicy"
description: "Creates or updates an inline policy attached to an IAM user"
tactics: ["privilege-escalation", "persistence"]
csp: "AWS"
service: "AWS - IAM"
tags: ["AWS", "IAM"]
---

## Overview
Adds or updates an inline policy document directly attached to an IAM user. This grants permissions to the user and can be used to escalate privileges or establish persistence by modifying access controls.

## Cloud Service
AWS - IAM

## Log Source
AWS CloudTrail

## Detection
- Inline policy granting administrative permissions (e.g., ":")
- Policy added to privileged/service accounts
- Policy modifications outside change windows
- Unusual principal creating/updating policies
- Policies with suspicious permissions (iam:, secretsmanager:, sts:AssumeRole)
- Multiple policy updates in short timeframe

## Reference
- [AWS API Reference](https://docs.aws.amazon.com/IAM/latest/APIReference/API_PutUserPolicy.html)