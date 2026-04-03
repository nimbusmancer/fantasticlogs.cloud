---
title: ModifyDBInstance
description: Modifies settings on an RDS database instance, such as instance class, storage, networking,
  and access configuration.
tactics:
  - exfiltration
techniques:
  - T1530
csp: AWS
service: AWS - RDS
tags: ["AWS", "RDS"]
---

### Event

Modifies an RDS instance configuration, potentially making it publicly accessible for data exfiltration.

### Security Context

- Modifying an RDS instance to enable public accessibility or change security groups exposes the database to the internet, enabling direct exfiltration of sensitive data.
- Adversaries modify database configurations to weaken network controls, change master credentials, or disable encryption — all of which facilitate unauthorized data access.

### Log Source

CloudTrail

### Sample Event
