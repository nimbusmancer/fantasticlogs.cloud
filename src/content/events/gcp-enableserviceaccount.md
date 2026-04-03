---
title: EnableServiceAccount
description: Re-enables a previously disabled GCP service account, restoring its ability to authenticate
  and make API calls.
tactics:
  - persistence
  - privilege-escalation
techniques:
  - T1098
csp: GCP
service: GCP - IAM
tags: ["GCP", "IAM"]
---

### Event

Re-enables a previously disabled GCP service account, restoring its ability to authenticate and make API calls.

### Security Context

- Account manipulation is a primary persistence technique, allowing adversaries to maintain access through modified permissions or credentials.

### Log Source

Cloud Audit Logs

### Sample Event
