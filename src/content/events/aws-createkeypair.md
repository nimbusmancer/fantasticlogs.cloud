---
title: "CreateKeyPair"
description: "Creates a new SSH key pair for EC2 instance access"
tactics: ["persistence", "lateral-movement"]
csp: "AWS"
service: "AWS - EC2"
tags: ["AWS", "EC2"]
---

## Overview
Creates a new SSH key pair for authenticating to EC2 instances. Returns the private key material which can be used to establish SSH connections. Attackers may create key pairs to maintain persistence or enable lateral movement to instances.

## Cloud Service
AWS - EC2

## Log Source
AWS CloudTrail

## Detection
- Key pair created by unusual principal
- Multiple key pairs created in short timeframe
- Key pair creation outside maintenance windows
- Key pair created from unexpected IP/region
- Key pair created after potential compromise indicators