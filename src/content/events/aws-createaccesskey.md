---
title: "CreateAccessKey"
description: "Generates new programmatic access credentials for an IAM user"
tactics: ["persistence", "privilege-escalation", "lateral-movement"]
csp: "AWS"
service: "AWS - IAM"
tags: ["AWS", "IAM"]
---

## Overview
Creates a new access key (access key ID and secret access key) for an IAM user. These are long-term credentials used for programmatic access to AWS resources via APIs, CLI, or SDKs.

## Cloud Service
AWS - IAM

## Log Source
AWS CloudTrail

## Detection
- Multiple access keys created in short timeframe
- Access key created for highly privileged user
- Access key creation outside normal business hours
- Access key created by unusual principal

## Reference