---
title: "GetSecretValue"
description: "Retrieves the encrypted secret value from AWS Secrets Manager"
tactics: ["credential-access", "privilege-escalation"]
csp: "AWS"
service: "AWS - Secrets Manager"
tags: ["AWS", "Secrets Manager"]
---

## Overview
Retrieves the contents of an encrypted secret stored in AWS Secrets Manager. Returns sensitive data such as database credentials, API keys, or other secrets that applications need to access AWS resources.

## Cloud Service
AWS - Secrets Manager

## Log Source
AWS CloudTrail

## Detection
- Unusual principal accessing secrets
- Multiple secrets accessed in short timeframe
- Secret access outside normal application patterns
- Failed GetSecretValue attempts (enumeration)
- Access from unexpected IP/region