---
title: users.sshPublicKeys.patch
description: "Updates an existing OS Login SSH public-key record (such as extending expiration); unlogged by Cloud Audit Logs."
tactics:
  - persistence
  - privilege-escalation
techniques:
  - T1098.004
csp: GCP
service: GCP - OS Login
tags: ["GCP", "OS Login"]
reviewNote: "Full audit reviewed: December 31, 2026 (Google Cloud OS Login view-audit-logs docs; MITRE ATT&CK v19.1). No native Cloud Audit Log sample included; Google documents UpdateSshPublicKey as unlogged."
---

### Event

`users.sshPublicKeys.patch` (`google.cloud.oslogin.v1.OsLoginService.UpdateSshPublicKey`) modifies an existing SSH public-key entry on an OS Login profile (addressed by its SHA-256 `fingerprint`) using an `updateMask`. Attackers or users can extend `expirationTimeUsec` (or remove expiration) without changing the key material or fingerprint.

### Security Context

Extending or removing the expiration of an ephemeral or expiring SSH key in OS Login quietly turns temporary access into long-lived persistence — including root/sudo access where `roles/compute.osAdminLogin` is bound (`T1098.004`). Because this method produces **no native Cloud Audit Log**, unauthorized key-lifetime extensions go undetected unless defenders monitor both key fingerprints **and** `expirationTimeUsec` in authorized inventories alongside guest SSH telemetry.

### Log Source

**Native Cloud Audit Log blind spot:** Google explicitly lists `google.cloud.oslogin.v1.OsLoginService.UpdateSshPublicKey` (alongside `CreateSshPublicKey`, `DeleteSshPublicKey`, `GetSshPublicKey`, `GetLoginProfile`, `ProvisionPosixAccount`, and `DeletePosixAccount`) under OS Login methods that **do not generate Cloud Audit Logs** (by contrast, [users.importSshPublicKey](/events/gcp-users-importsshpublickey/) is documented under opt-in `DATA_WRITE`). Enabling `oslogin.googleapis.com` Data Access logging does not produce records for explicitly unlogged methods. Compensate with guest `sshd` / PAM authentication logs, IAP tunnel logs, and periodic authorized OS Login profile snapshots.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `users/{user}/sshPublicKeys/{fingerprint}` | Profile key identifier captured in periodic inventories (fingerprint stays unchanged when only expiration is modified; not a native audit field). |
| `expirationTimeUsec` | Key expiration timestamp in microseconds — compare across snapshots to detect unauthorized lifetime extensions. |
| `updateMask` | API mask specifying modified fields (`expirationTimeUsec`, `key`); absent from Cloud Audit Logs because the call is unlogged. |
| `sshd` | Guest OS authentication logs (`/var/log/auth.log` / `journalctl -u sshd`) proving whether the extended key authenticated to VMs. |

### What to Investigate

1. Compare authorized before/after OS Login profile snapshots for both SSH fingerprints **and** `expirationTimeUsec` changes (diffing fingerprints alone misses expiration extensions).
2. Review guest `sshd` and PAM OS Login logs (collected via Ops Agent) alongside IAP TCP tunnel logs to detect logins using keys that should have expired.
3. Audit `roles/compute.osLogin` and `roles/compute.osAdminLogin` bindings ([add-iam-policy-binding](/events/gcp-add-iam-policy-binding/)) and verify whether OS Login 2FA (`enable-oslogin-2fa`) is enforced.
4. Check companion SSH persistence vectors: [users.importSshPublicKey](/events/gcp-users-importsshpublickey/), [compute.instances.setMetadata](/events/gcp-compute-instances-setmetadata/), and [compute.projects.setCommonInstanceMetadata](/events/gcp-compute-projects-setcommoninstancemetadata/).

### Sample Event

No native Cloud Audit Log sample is provided because Google explicitly lists `google.cloud.oslogin.v1.OsLoginService.UpdateSshPublicKey` as not generating Cloud Audit Logs. Detect unauthorized expiry extensions through authorized OS Login profile inventories (tracking `expirationTimeUsec`), OS Login 2FA enforcement, and guest `sshd` authentication telemetry.

### Sources

- [OS Login API: users.sshPublicKeys.patch](https://docs.cloud.google.com/compute/docs/oslogin/rest/v1/users.sshPublicKeys/patch)
- [OS Login: View Audit Logs](https://docs.cloud.google.com/compute/docs/oslogin/view-audit-logs)
- [Compute Engine: Set Up OS Login](https://docs.cloud.google.com/compute/docs/oslogin/set-up-oslogin)
- [MITRE ATT&CK T1098.004](https://attack.mitre.org/techniques/T1098/004/)
