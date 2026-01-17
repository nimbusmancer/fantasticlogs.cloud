---
title: "SendCommand"
description: "Executes commands on managed EC2 instances"
tactics: ["execution", "lateral-movement"]
csp: "AWS"
service: "AWS - SSM"
tags: ["AWS", "SSM", "EC2"]
---

## Overview
The SendCommand call instructs the SSM Agent on the target instance(s) to execute a specified command or SSM Document.

## Cloud Service
AWS - SSM

## Log Source
AWS CloudTrail

## Detection
- Anomalous SSM SendCommand events.
- SendCommand events on multiple EC2 instances.

## Reference
- [AWS SendCommand](https://docs.aws.amazon.com/systems-manager/latest/APIReference/API_SendCommand.html)