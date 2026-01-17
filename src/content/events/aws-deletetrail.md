---
title: "DeleteTrail"
description: "Permanently deletes a CloudTrail configuration"
tactics: ["defense-evasion"]
csp: "AWS"
service: "AWS - CloudTrail"
tags: ["AWS", "CloudTrail"]
---
## Overview
Permanently removes a CloudTrail trail, deleting its configuration and stopping all logging for that trail.

## Cloud Service
AWS - CloudTrail

## Log Source
AWS CloudTrail

## Detection
- DeleteTrail event on production/security trails
- Trail deletion by unusual principal
- DeleteTrail followed by suspicious activity
- Multiple trails deleted in short timeframe
- Trail deletion outside maintenance windows
- Organization-level trail deletion