---
title: UpdateDevEndpoint
description: Updates a Glue development endpoint, potentially injecting SSH public keys for unauthorized
  access.
tactics:
  - privilege-escalation
techniques:
  - T1098
csp: AWS
service: AWS - Glue
tags: ["AWS", "Glue"]
---

### Event

Updates a Glue development endpoint, potentially injecting SSH public keys for unauthorized access.

### Security Context

- Updating a dev endpoint's SSH public key grants the attacker direct SSH access to the endpoint with the Glue service role's credentials, bypassing normal authentication controls.
- This technique allows an adversary to inject their own SSH key into an existing endpoint, gaining interactive access to a compute resource with broad data permissions.

### Log Source

CloudTrail

### Sample Event
