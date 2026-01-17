---
title: "GetSessionToken"
description: "Obtains temporary security credentials for an IAM user or root account"
tactics: ["credential-access", "defense-evasion"]
csp: "AWS"
service: "AWS - STS"
tags: ["AWS", "STS"]
---

## Overview
Returns temporary security credentials (access key ID, secret access key, session token) for an existing IAM user or root account. Unlike AssumeRole, this doesn't switch roles but creates temporary credentials with the same permissions as the calling identity.

## Cloud Service
AWS - STS

## Log Source
AWS CloudTrail

## Detection
- Session tokens requested from unusual IP/region
- High volume of GetSessionToken calls
- Session token requests outside normal patterns