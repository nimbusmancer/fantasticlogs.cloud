---
title: users.sshPublicKeys.patch
description: Updates an existing SSH public key in a user's GCP OS Login profile.
tactics:
  - persistence
  - lateral-movement
techniques:
  - T1098.004
  - T1021.004
csp: GCP
service: GCP - OS Login
tags: ["GCP", "OS Login"]
---

### Event

Updates an existing SSH public key in a user's GCP OS Login profile.

### Security Context

- Creating long-lived access keys or credentials provides persistent access that survives password resets and session revocations.
- SSH-based lateral movement provides adversaries with interactive command-line access to other compute instances in the environment.

### Log Source

Cloud Audit Logs

### Sample Event

> **This API does not produce audit logs.** Per [Google's OS Login documentation](https://cloud.google.com/iam/docs/audit-logging/audit-logging-osconfig), `UpdateSshPublicKey` is on the explicit list of methods that do not generate Cloud Audit Log entries. The non-loggability IS the security story: defenders cannot directly observe this API call.
>
> **Compensating controls:**
> - Periodically poll `getLoginProfile` for each user and diff the SSH public-key fingerprints.
> - Monitor VM-side `sshd` authentication logs for unexpected key fingerprints.
> - Enforce an organization policy that disables OS Login key uploads outside approved workflows.

No sample JSON is available because Google does not log this operation.
