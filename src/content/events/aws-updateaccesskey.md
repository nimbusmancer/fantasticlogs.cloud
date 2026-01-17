---
title: "UpdateAccessKey"
description: "Changes the status of an IAM access key between Active/Inactive"
tactics: ["persistence", "defense-evasion"]
csp: "AWS"
service: "AWS - IAM"
tags: ["AWS", "IAM"]
---

## Overview
Updates the status of an IAM user's access key, switching it between Active and Inactive states. This allows enabling or disabling programmatic access without deleting the key.

## Cloud Service
AWS - IAM

## Log Source
AWS CloudTrail

## Detection
- Access key reactivated after long dormancy
- Rapid status changes (Active/Inactive toggling)
- Key status change for privileged users
- Status changes outside maintenance windows
- Suspicious principal performing updates