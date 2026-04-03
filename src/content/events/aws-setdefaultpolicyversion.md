---
title: SetDefaultPolicyVersion
description: Sets the default version of an IAM managed policy, changing which version of the policy
  is active for all attached entities.
tactics:
  - privilege-escalation
techniques:
  - T1098
csp: AWS
service: AWS - IAM
tags: ["AWS", "IAM"]
---

### Event

Sets the default version of an IAM managed policy, changing which version of the policy is active for all attached entities.

### Security Context

- Switching the default policy version activates a pre-staged set of permissions, allowing an attacker to escalate privileges by reverting to or activating a version with broader access.
- This is a known IAM privilege escalation technique — an adversary creates a permissive policy version and then sets it as default to immediately gain elevated access across all attached principals.

### Log Source

CloudTrail

### Sample Event
