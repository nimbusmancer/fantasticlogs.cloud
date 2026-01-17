---
title: "CreateRole"
description: "Creates a new IAM role with specified trust and permissions policies"
tactics: ["privilege-escalation", "persistence"]
csp: "AWS"
service: "AWS - IAM"
tags: ["AWS", "IAM"]
---

## Overview
Creates a new IAM role with a trust policy that defines which principals can assume it. Roles are commonly used for delegation, cross-account access, and service permissions. Attackers may create roles to escalate privileges or establish backdoor access.

## Cloud Service
AWS - IAM

## Log Source
AWS CloudTrail

## Detection
- Role created with overly permissive trust policy (wildcards in Principal)
- Role with cross-account trust to unknown/external accounts
- Role allowing public AssumeRole access
- Role creation by unusual/compromised principal
- Role created outside change management windows
- Multiple roles created in short timeframe
- Role with administrative permissions attached