---
title: DeleteDetector
description: Disables and permanently deletes a GuardDuty detector in the region, stopping all
  threat detection.
tactics:
  - defense-evasion
techniques:
  - T1562
csp: AWS
service: AWS - GuardDuty
tags: ["AWS", "GuardDuty"]
---

### Event

Disables and permanently deletes a GuardDuty detector in the region, stopping all threat detection.

### Security Context

- Impairing defenses allows adversaries to operate freely by removing security controls that would otherwise detect or block their activity.
- Tampering with cloud security services blinds defenders to threats and may indicate an adversary is preparing for further malicious activity.

### Log Source

CloudTrail

### Sample Event
