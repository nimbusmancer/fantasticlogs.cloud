---
title: "CreateLoginProfile"
description: "Creates a password for an IAM user to enable console access"
tactics: ["persistence", "privilege-escalation"]
csp: "AWS"
service: "AWS - IAM"
tags: ["AWS", "IAM"]
---
## Overview
Creates a password for an IAM user, enabling them to sign in to the AWS Management Console. Attackers may use this to establish console access for programmatic-only users or to gain persistence through password-based authentication.

## Cloud Service
AWS - IAM

## Log Source
AWS CloudTrail

## Detection
- Login profile created for service/application accounts
- Login profile created for previously programmatic-only users
- Profile created by unusual principal
- Password created for highly privileged users
- Login profile creation outside maintenance windows
- Multiple profiles created in short timeframe
- Profile created without MFA requirement