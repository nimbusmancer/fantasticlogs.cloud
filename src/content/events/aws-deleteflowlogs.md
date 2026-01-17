---
title: "DeleteFlowLogs"
description: "Deletes VPC Flow Logs to stop network traffic logging"
tactics: ["defense-evasion"]
csp: "AWS"
service: "AWS - VPC"
tags: ["AWS", "VPC"]
---
## Overview
Deletes VPC Flow Logs that capture information about IP traffic going to and from network interfaces in a VPC. Attackers may delete flow logs to hide network-based attacks, data exfiltration, or lateral movement activities.

## Cloud Service
AWS - VPC

## Log Source
AWS CloudTrail

## Detection
- Flow logs deleted for production/sensitive VPCs
- Flow logs deletion by unusual principal
- Multiple flow logs deleted in short timeframe
- Flow logs deleted outside maintenance windows
- Deletion immediately after suspicious network events