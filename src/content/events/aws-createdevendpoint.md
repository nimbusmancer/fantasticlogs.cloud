---
title: CreateDevEndpoint
description: Creates a Glue development endpoint providing SSH access into the Glue VPC with the Glue
  service role.
tactics:
  - privilege-escalation
techniques:
  - T1098
csp: AWS
service: AWS - Glue
tags: ["AWS", "Glue"]
---

### Event

Creates a Glue development endpoint providing SSH access into the Glue VPC with the Glue service role.

### Security Context

- Glue dev endpoints grant SSH access with the Glue service role's credentials, which often have broad data access permissions across S3, RDS, and other data stores.
- Adversaries create dev endpoints to escalate privileges by leveraging the Glue service role, which may have access to sensitive data resources that the original compromised identity cannot reach directly.

### Log Source

CloudTrail

### Sample Event
