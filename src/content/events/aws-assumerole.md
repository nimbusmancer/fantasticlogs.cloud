---
title: "AssumeRole"
description: "Returns a set of temporary security credentials"
tactics: ["initial-access", "privilege-escalation", "lateral-movement"]
techniques: ["T1", "T2"]
csp: "AWS"
service: "AWS - STS"
tags: ["AWS", "STS", "IAM"]
---

## Overview
Returns a set of temporary security credentials that you can use to access AWS resources. These temporary credentials consist of an access key ID, a secret access key, and a security token. Typically, you use AssumeRole within your account or for cross-account access.

## Cloud Service
AWS - STS

## Log Source
AWS CloudTrail

## Detection
- AssumeRole brute force, several failed AssumeRole events to different roles from the same principal

## Reference
- [AWS AssumeRole](https://docs.aws.amazon.com/STS/latest/APIReference/API_AssumeRole.html)