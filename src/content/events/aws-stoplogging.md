---
title: "StopLogging"
description: "Disables CloudTrail logging for a specified trail"
tactics: ["defense-evasion"]
csp: "AWS"
service: "AWS - CloudTrail"
tags: ["AWS", "CloudTrail"]
---

## Overview
Stops CloudTrail from logging API activity for a specified trail. This prevents the recording of AWS account activity and can be used by attackers to evade detection and hide malicious actions.

## Cloud Service
AWS - CloudTrail

## Log Source
AWS CloudTrail

## Detection
- StopLogging event on production/security trails
- Logging stopped by unusual principal
- Multiple trails disabled in short timeframe
- Logging stopped outside maintenance windows