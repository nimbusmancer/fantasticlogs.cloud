---
title: users.importSshPublicKey
description: "Imports an SSH public key into a user's OS Login profile; currently unlogged by Cloud Audit Logs."
tactics:
  - persistence
  - privilege-escalation
techniques:
  - T1098.004
csp: GCP
service: GCP - OS Login
tags: ["GCP", "OS Login"]
reviewNote: "Full audit reviewed: November 28, 2026 (Google Cloud docs & MITRE ATT&CK v19.1). No native Cloud Audit Log sample included; Google documents ImportSshPublicKey as unlogged (verify live emission in lab)."
---

### Event

`users.importSshPublicKey` (`google.cloud.oslogin.v1.OsLoginService.ImportSshPublicKey`) registers an SSH public key (with optional `expirationTimeUsec`) on a Google Cloud user or service account's OS Login profile and returns `loginProfile`. Unlike [compute.instances.setMetadata](/events/gcp-compute-instances-setmetadata/) or [compute.projects.setCommonInstanceMetadata](/events/gcp-compute-projects-setcommoninstancemetadata/), OS Login keys follow the identity across every OS Login-enabled VM where the identity holds `roles/compute.osLogin` or `roles/compute.osAdminLogin`.

### Security Context

Registering an unauthorized SSH key in OS Login creates portable SSH persistence — and root/sudo access on VMs where the identity holds `roles/compute.osAdminLogin` (`T1098.004`) — **with a major detection blind spot** because Google Cloud Audit Logs do not record `ImportSshPublicKey` calls. An attacker who compromises a human Google session or a service account authorized for OS Login can silently implant an SSH key without triggering `compute.instances.setMetadata` alerts. Key registration alone does not grant VM IAM roles or prove an SSH login occurred.

### Log Source

**Native Cloud Audit Log blind spot:** Google Cloud's OS Login audit logging reference (`compute/docs/oslogin/view-audit-logs`) lists `google.cloud.oslogin.v1.OsLoginService.ImportSshPublicKey` (alongside `CreateSshPublicKey`, [users.sshPublicKeys.patch](/events/gcp-users-sshpublickeys-patch/), `DeleteSshPublicKey`, and `GetLoginProfile`) among OS Login methods that **do not generate Cloud Audit Logs** — even when `oslogin.googleapis.com` Data Access logging is enabled. *(Because historical localized docs briefly referenced `DATA_WRITE` coverage, verify live emission in your own GCP project before relying on Cloud Logging rules.)* Compensate with guest `sshd` / PAM OS Login logs, IAP TCP tunnel logs, Google Workspace sign-in logs, and periodic authorized OS Login profile snapshots.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `users/{user}/sshPublicKeys/{fingerprint}` | OS Login profile key resource path and SHA-256 fingerprint captured via periodic `gcloud compute os-login ssh-keys list` snapshots (not a native audit field). |
| `expirationTimeUsec` | Key expiration timestamp in microseconds — watch for non-expiring keys (`0` or absent) or extended lifetimes ([users.sshPublicKeys.patch](/events/gcp-users-sshpublickeys-patch/)). |
| `loginProfile` | OS Login profile container mapping POSIX UID/username and bound SSH keys to the Google identity. |
| `sshd` | Guest OS authentication logs (`/var/log/auth.log` / `journalctl -u sshd`) recording the actual accepted SSH key fingerprint and source IP upon VM login. |

### What to Investigate

1. Check guest `sshd` and OS Login PAM logs (forwarded to Cloud Logging via Ops Agent) for new SSH key fingerprints authenticating to OS Login-enabled VMs, correlating with IAP tunnel logs or VPC Flow Logs.
2. Compare authorized OS Login profile snapshots (`gcloud compute os-login describe-profile` / `ssh-keys list`) to spot newly added fingerprints or missing `expirationTimeUsec` values; note that snapshots do not identify the exact API caller or timestamp.
3. Audit IAM bindings granting `roles/compute.osLogin`, `roles/compute.osAdminLogin`, and `roles/iam.serviceAccountUser` ([add-iam-policy-binding](/events/gcp-add-iam-policy-binding/)) to determine which VMs the compromised identity can reach.
4. Check for fallback non-OS-Login paths such as [compute.instances.setMetadata](/events/gcp-compute-instances-setmetadata/), [compute.projects.setCommonInstanceMetadata](/events/gcp-compute-projects-setcommoninstancemetadata/), and [google.ssh-serialport.v1.connect](/events/gcp-google-ssh-serialport-v1-connect/).

### Sample Event

No native Cloud Audit Log sample is provided because Google documents `google.cloud.oslogin.v1.OsLoginService.ImportSshPublicKey` as not generating Cloud Audit Logs. Treat OS Login SSH key registration as a known control-plane logging blind spot and rely on guest `sshd`/PAM telemetry, IAP tunnel audit logs, IAM role monitoring (`osLogin`/`osAdminLogin`), and periodic authorized profile inventories.

### Sources

- [OS Login API: users.importSshPublicKey](https://docs.cloud.google.com/compute/docs/oslogin/rest/v1/users/importSshPublicKey)
- [OS Login: View Audit Logs](https://docs.cloud.google.com/compute/docs/oslogin/view-audit-logs)
- [Compute Engine: Set Up OS Login](https://docs.cloud.google.com/compute/docs/oslogin/set-up-oslogin)
- [Compute Engine: Add SSH Keys to VMs](https://docs.cloud.google.com/compute/docs/connect/add-ssh-keys)
- [MITRE ATT&CK T1098.004](https://attack.mitre.org/techniques/T1098/004/)
