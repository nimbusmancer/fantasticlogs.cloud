---
title: "Sophisticated Phishing Campaign Targeting Finance Sector"
description: "Multi-stage phishing campaign using compromised email accounts and credential harvesting"
date: 2024-01-15
tactics: ["initial-access", "credential-access", "collection"]
severity: "high"
tags: ["phishing", "email", "finance", "credential-harvesting"]
---

## Overview

A sophisticated phishing campaign was discovered targeting employees in the finance sector. The attack utilized compromised legitimate email accounts to send convincing phishing emails that led to credential harvesting pages.

## Attack Vector

The attackers used previously compromised email accounts from partner organizations to send phishing emails. This made the emails appear more legitimate as they came from known contacts.

## Indicators of Compromise

- Suspicious login attempts from foreign IP addresses
- Unusual email forwarding rules set up on compromised accounts
- Fake login pages hosted on compromised WordPress sites

## Mitigation

- Implement multi-factor authentication
- Regular security awareness training
- Email security solutions with advanced threat protection
- Monitor for unusual login patterns