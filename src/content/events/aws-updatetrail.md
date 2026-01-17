---
title: "UpdateTrail"
description: "Modifies the configuration of an existing CloudTrail trail"
tactics: ["defense-evasion"]
csp: "AWS"
service: "AWS - CloudTrail"
tags: ["AWS", "CloudTrail"]
---
## Overview
Updates the configuration of a CloudTrail trail, including S3 bucket destination, SNS topic, log file validation, and other settings. Attackers may modify trails to redirect logs, disable validation, or reduce logging scope.

## Cloud Service
AWS - CloudTrail

## Log Source
AWS CloudTrail

## Detection
- Trail S3 bucket changed to external/untrusted location
- Trail updated by unusual principal
- Multi-region logging disabled
- Trail scope reduced
- Trail updates outside maintenance windows