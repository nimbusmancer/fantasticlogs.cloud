---
title: logging.projects.exclusions.create
description: Creates a log exclusion rule in Cloud Logging that prevents matching log entries from
  being ingested.
tactics:
  - defense-evasion
techniques:
  - T1562
csp: GCP
service: GCP - Cloud Logging
tags: ["GCP", "Cloud Logging"]
---

### Event

Creates a log exclusion rule in Cloud Logging that prevents matching log entries from being ingested.

### Security Context

- Impairing defenses allows adversaries to operate freely by removing security controls that would otherwise detect or block their activity.
- Modifications to logging and monitoring infrastructure can create blind spots that allow adversary activity to go undetected.

### Log Source

Cloud Audit Logs

### Sample Event
