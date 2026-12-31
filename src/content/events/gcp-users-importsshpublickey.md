---
title: users.importSshPublicKey
description: "Imports an SSH public key into a user's OS Login profile; requires opt-in DATA_WRITE Data Access audit logging on oslogin.googleapis.com."
tactics:
  - persistence
  - privilege-escalation
techniques:
  - T1098.004
csp: GCP
service: GCP - OS Login
tags: ["GCP", "OS Login"]
reviewNote: "Full audit reviewed: December 31, 2026 (Google Cloud OS Login view-audit-logs & REST API docs; MITRE ATT&CK v19.1). Sample is synthetic; DATA_WRITE emission and field presence for ImportSshPublicKey await live lab capture."
---

### Event

`users.importSshPublicKey` (`google.cloud.oslogin.v1.OsLoginService.ImportSshPublicKey`, and `v1beta`) registers an SSH public key (with optional `expirationTimeUsec`) on a Google Cloud user or service account's OS Login profile and returns `loginProfile`. Unlike [compute.instances.setMetadata](/events/gcp-compute-instances-setmetadata/) or [compute.projects.setCommonInstanceMetadata](/events/gcp-compute-projects-setcommoninstancemetadata/), OS Login keys follow the identity across every OS Login-enabled VM where the identity holds `roles/compute.osLogin` or `roles/compute.osAdminLogin`.

### Security Context

Registering an unauthorized SSH key in OS Login creates portable SSH persistence — and root/sudo access on VMs where the identity holds `roles/compute.osAdminLogin` (`T1098.004`) — while remaining invisible in default Admin Activity logs because `ImportSshPublicKey` is classified as a **Data Access (`DATA_WRITE`)** event (off by default). An attacker who compromises a human Google session or a service account authorized for OS Login can implant an SSH key without triggering `compute.instances.setMetadata` alerts whenever `oslogin.googleapis.com` `DATA_WRITE` logging is not explicitly enabled. Key registration alone does not grant VM IAM roles or prove an SSH login occurred.

### Log Source

Google Cloud Audit Logs (**Data Access — `DATA_WRITE`**, **disabled by default**, `cloudaudit.googleapis.com%2Fdata_access`, `severity: INFO`) with `protoPayload.serviceName: oslogin.googleapis.com` and `protoPayload.methodName: google.cloud.oslogin.v1.OsLoginService.ImportSshPublicKey` (or `v1beta`). Per live Google Cloud OS Login audit logging documentation (`compute/docs/oslogin/view-audit-logs`), `ImportSshPublicKey` generates `DATA_WRITE` audit logs tied to `compute.oslogin.updateExternalUser` when `DATA_WRITE` Data Access logging is enabled on `oslogin.googleapis.com` (reading `_Default` Data Access logs requires `roles/logging.privateLogViewer`), whereas sibling methods `CreateSshPublicKey`, [UpdateSshPublicKey](/events/gcp-users-sshpublickeys-patch/), `DeleteSshPublicKey`, `GetSshPublicKey`, `GetLoginProfile`, `ProvisionPosixAccount`, and `DeletePosixAccount` are explicitly listed under methods that **do not produce audit logs**. Because coverage depends on opt-in `DATA_WRITE` configuration (and sibling key-mutation APIs remain unlogged), pair `oslogin.googleapis.com` Data Access rules with guest `sshd` / PAM OS Login logs, IAP TCP tunnel logs, and periodic authorized OS Login profile snapshots.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `protoPayload.methodName` | OS Login SSH public-key import (`google.cloud.oslogin.v1.OsLoginService.ImportSshPublicKey` or `v1beta` in opt-in `DATA_WRITE` logs). |
| `protoPayload.authenticationInfo.principalEmail` | Identity importing the SSH key into the target OS Login profile. |
| `protoPayload.resourceName`, `protoPayload.request.parent` | Target OS Login user/service-account profile (`users/{user}`). |
| `protoPayload.authorizationInfo` | Checked `compute.oslogin.updateExternalUser` permission (`DATA_WRITE`) and grant outcome. |
| `protoPayload.request.sshPublicKey.expirationTimeUsec` | Key expiration timestamp in microseconds (when logged) — watch for non-expiring keys (`0` or absent) or extended lifetimes ([users.sshPublicKeys.patch](/events/gcp-users-sshpublickeys-patch/)). |
| `protoPayload.requestMetadata.callerIp`, `timestamp` | Source IP and import time; correlate with guest `sshd` authentication logs (`/var/log/auth.log` / `journalctl -u sshd`). |

### What to Investigate

1. Confirm `DATA_WRITE` Data Access audit logging is enabled on `oslogin.googleapis.com` (and remember sibling `CreateSshPublicKey` / `UpdateSshPublicKey` calls remain unlogged), then verify `principalEmail`, target `users/{user}`, and `callerIp` against authorized developer access.
2. Inspect guest `sshd` and OS Login PAM logs (forwarded to Cloud Logging via Ops Agent) for new SSH key fingerprints authenticating to OS Login-enabled VMs, correlating with IAP tunnel logs or VPC Flow Logs.
3. Compare authorized OS Login profile snapshots (`gcloud compute os-login describe-profile` / `ssh-keys list`) to catch unlogged key additions or missing `expirationTimeUsec` values, and audit IAM bindings granting `roles/compute.osLogin`, `roles/compute.osAdminLogin`, and `roles/iam.serviceAccountUser` ([add-iam-policy-binding](/events/gcp-add-iam-policy-binding/)).
4. Check for fallback non-OS-Login paths such as [compute.instances.setMetadata](/events/gcp-compute-instances-setmetadata/), [compute.projects.setCommonInstanceMetadata](/events/gcp-compute-projects-setcommoninstancemetadata/), and [google.ssh-serialport.v1.connect](/events/gcp-google-ssh-serialport-v1-connect/).

### Sample Event

**Synthetic scenario.** With `DATA_WRITE` Data Access logging enabled on `oslogin.googleapis.com`, `draco@fantasticlogs.cloud` imports an SSH public key (`ImportSshPublicKey`) for project `fantasticlogs-prod` with `expirationTimeUsec` omitted (non-expiring). Exact `request`/`response` field inclusion and `resource.type` for `oslogin.googleapis.com` `DATA_WRITE` records remain unverified against a live lab capture.

```json
{
  "protoPayload": {
    "@type": "type.googleapis.com/google.cloud.audit.AuditLog",
    "authenticationInfo": {
      "principalEmail": "draco@fantasticlogs.cloud"
    },
    "requestMetadata": {
      "callerIp": "203.0.113.66",
      "callerSuppliedUserAgent": "google-cloud-sdk gcloud/515.0.0 command/gcloud.compute.os-login.ssh-keys.add python/3.12.7 Linux/6.8.0-1015-gcp",
      "requestAttributes": {
        "time": "2026-04-16T10:12:04.110000000Z",
        "auth": {}
      },
      "destinationAttributes": {}
    },
    "serviceName": "oslogin.googleapis.com",
    "methodName": "google.cloud.oslogin.v1.OsLoginService.ImportSshPublicKey",
    "authorizationInfo": [
      {
        "resource": "projects/fantasticlogs-prod",
        "permission": "compute.oslogin.updateExternalUser",
        "granted": true
      }
    ],
    "resourceName": "users/draco@fantasticlogs.cloud",
    "request": {
      "@type": "type.googleapis.com/google.cloud.oslogin.v1.ImportSshPublicKeyRequest",
      "parent": "users/draco@fantasticlogs.cloud",
      "projectId": "fantasticlogs-prod"
    },
    "status": {}
  },
  "insertId": "evt030000000025",
  "resource": {
    "type": "audited_resource",
    "labels": {
      "project_id": "fantasticlogs-prod",
      "service": "oslogin.googleapis.com",
      "method": "google.cloud.oslogin.v1.OsLoginService.ImportSshPublicKey"
    }
  },
  "timestamp": "2026-04-16T10:12:04.310000Z",
  "severity": "INFO",
  "logName": "projects/fantasticlogs-prod/logs/cloudaudit.googleapis.com%2Fdata_access",
  "receiveTimestamp": "2026-04-16T10:12:04.810000Z"
}
```

### Sources

- [OS Login API: users.importSshPublicKey](https://docs.cloud.google.com/compute/docs/oslogin/rest/v1/users/importSshPublicKey)
- [OS Login: View Audit Logs](https://docs.cloud.google.com/compute/docs/oslogin/view-audit-logs)
- [Compute Engine: Set Up OS Login](https://docs.cloud.google.com/compute/docs/oslogin/set-up-oslogin)
- [Compute Engine: Add SSH Keys to VMs](https://docs.cloud.google.com/compute/docs/connect/add-ssh-keys)
- [MITRE ATT&CK T1098.004](https://attack.mitre.org/techniques/T1098/004/)
