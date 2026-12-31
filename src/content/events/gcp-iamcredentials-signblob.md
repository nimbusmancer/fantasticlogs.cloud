---
title: iamcredentials.SignBlob
description: "Signs an arbitrary byte payload using a GCP service account's Google-managed private key—enabling forged Cloud Storage V4 signed URLs and custom signatures."
tactics:
  - privilege-escalation
  - collection
techniques:
  - T1548.005
  - T1530
csp: GCP
service: GCP - IAM
tags: ["GCP", "IAM", "Signed URLs", "Impersonation"]
reviewNote: "Full audit reviewed: December 31, 2026 (Google Cloud IAM Service Account Credentials API Audit Logging docs; MITRE ATT&CK v19.1). Sample is synthetic; IAM Credentials SignBlob request payload redaction awaits lab capture."
---

### Event

Calls the IAM Service Account Credentials API (`iamcredentials.googleapis.com`, `methodName: SignBlob`) to cryptographically sign an arbitrary byte payload (`request.payload`) using a target GCP service account's system-managed RSA private key—without needing or creating an exported JSON private key file. Requires `iam.serviceAccounts.signBlob` (included in `roles/iam.serviceAccountTokenCreator`).

### Security Context

`SignBlob` is a stealthy service-account impersonation (`T1548.005`, matching sibling `GenerateAccessToken`, `GenerateIdToken`, and `SignJwt`) and unauthenticated cloud-storage collection primitive (`T1530`). Its most dangerous real-world abuse is **forging Cloud Storage V4 Signed URLs** (valid up to 7 days): an attacker with `iam.serviceAccounts.signBlob` on a storage-reading service account can sign a V4 Signed URL for any sensitive GCS object and download it from anywhere on the public internet with zero GCP authentication—bypassing Service Account key creation policies (`disableServiceAccountKeyCreation`) and avoiding `GenerateAccessToken` alerts. Because `SignBlob` is a Data Access operation and is **disabled by default**, organizations must explicitly enable `ADMIN_READ`/`DATA_READ` Data Access audit logs on `iam.googleapis.com` (or `allServices`) to capture `iamcredentials.googleapis.com` activity. Web apps that generate legitimate client-side GCS upload/download signed URLs also call `SignBlob`, so baseline approved signing service accounts and alert on interactive users or unexpected target service accounts.

### Log Source

Google Cloud Audit Logs (**Data Access**, disabled by default, `cloudaudit.googleapis.com%2Fdata_access`) with `protoPayload.serviceName: iamcredentials.googleapis.com` and `protoPayload.methodName: SignBlob`. **Enablement nuance:** in GCP Console / IAM `auditConfigs`, enable Data Access logs (`ADMIN_READ`/`DATA_READ`) under **`iam.googleapis.com`** (or `allServices`), not directly on `iamcredentials.googleapis.com`; viewing `_Default` Data Access logs also requires `roles/logging.privateLogViewer`. The signed `payload` bytes are omitted/redacted from the audit log, so defenders see *who* signed on behalf of *which* service account (`resourceName`), not the exact GCS object path signed.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `protoPayload.methodName` | Arbitrary blob signing via a service account's managed private key (`SignBlob`). |
| `protoPayload.authenticationInfo.principalEmail` | Caller invoking `SignBlob`; alert on human users or principals outside dedicated URL-signing workloads. |
| `protoPayload.resourceName`, `protoPayload.request.name` | Target GCP service account whose private key signed the payload (`protoPayload.resourceName` emits the numeric `unique_id`, `projects/-/serviceAccounts/<unique_id>`, while `protoPayload.request.name` and `resource.labels.email_id` carry the service account email). |
| `protoPayload.request.delegates` | Impersonation chain if multi-hop delegation was used prior to signing (omitted on direct, non-delegated calls). |
| `protoPayload.requestMetadata.callerIp` | Client IP issuing the signing call; correlate with `callerSuppliedUserAgent`. |
| `protoPayload.response.keyId` | Google-managed key ID used to produce the signature. |

### What to Investigate

1. Check the IAM permissions of the target service account in `protoPayload.resourceName`—especially `roles/storage.objectViewer` or `objectAdmin` on sensitive buckets (signed URLs inherit the signing service account's GCS permissions!).
2. Pivot into GCS Data Access logs ([storage.objects.get](/events/gcp-storage-objects-get/)) around and after `timestamp` for downloads authenticated via signed URL (`principalEmail` matching the signing service account from unusual external `callerIp` addresses!).
3. Correlate companion impersonation calls by the same caller: [GenerateAccessToken](/events/gcp-generateaccesstoken/), [GenerateIdToken](/events/gcp-iamcredentials-generateidtoken/), and [SignJwt](/events/gcp-iam-serviceaccounts-signjwt/).
4. Note that forged V4 Signed URLs remain valid until expiration (up to 7 days) unless the signing service account is disabled or its GCS bucket permissions are revoked—act quickly if unauthorized signing occurred.

### Sample Event

**Synthetic scenario.** `draco@fantasticlogs.cloud` calls `SignBlob` directly (no `request.delegates` chain is present in this single-hop example) targeting `gcs-backup-reader@fantasticlogs-prod.iam.gserviceaccount.com` (`unique_id: 112233445566778899002`) from `gcloud storage sign-url` on external IP `203.0.113.66`. Exact `request`/`response` field redaction remains unverified against a live lab capture.

```json
{
  "protoPayload": {
    "@type": "type.googleapis.com/google.cloud.audit.AuditLog",
    "authenticationInfo": {
      "principalEmail": "draco@fantasticlogs.cloud"
    },
    "requestMetadata": {
      "callerIp": "203.0.113.66",
      "callerSuppliedUserAgent": "google-cloud-sdk gcloud/515.0.0 command/gcloud.storage.sign-url python/3.12.7 Linux/6.8.0-1015-gcp",
      "requestAttributes": {
        "time": "2026-04-16T10:32:14.120000000Z",
        "auth": {}
      },
      "destinationAttributes": {}
    },
    "serviceName": "iamcredentials.googleapis.com",
    "methodName": "SignBlob",
    "authorizationInfo": [
      {
        "resource": "projects/-/serviceAccounts/112233445566778899002",
        "permission": "iam.serviceAccounts.signBlob",
        "granted": true
      }
    ],
    "resourceName": "projects/-/serviceAccounts/112233445566778899002",
    "request": {
      "@type": "type.googleapis.com/google.iam.credentials.v1.SignBlobRequest",
      "name": "projects/-/serviceAccounts/gcs-backup-reader@fantasticlogs-prod.iam.gserviceaccount.com"
    },
    "response": {
      "@type": "type.googleapis.com/google.iam.credentials.v1.SignBlobResponse",
      "keyId": "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4"
    },
    "status": {}
  },
  "insertId": "evt030000000010",
  "resource": {
    "type": "service_account",
    "labels": {
      "project_id": "fantasticlogs-prod",
      "email_id": "gcs-backup-reader@fantasticlogs-prod.iam.gserviceaccount.com",
      "unique_id": "112233445566778899002"
    }
  },
  "timestamp": "2026-04-16T10:32:14.310000Z",
  "severity": "INFO",
  "logName": "projects/fantasticlogs-prod/logs/cloudaudit.googleapis.com%2Fdata_access",
  "receiveTimestamp": "2026-04-16T10:32:14.790000Z"
}
```

### Sources

- [Google Cloud IAM Credentials API: projects.serviceAccounts.signBlob](https://cloud.google.com/iam/docs/reference/credentials/rest/v1/projects.serviceAccounts/signBlob)
- [IAM Service Account Credentials API Audit Logging](https://docs.cloud.google.com/iam/docs/audit-logging/audit-logging-iamcreds)
- [Google Cloud Storage: V4 signing process with Cloud Storage tools](https://cloud.google.com/storage/docs/access-control/signing-urls-with-helpers)
- [MITRE ATT&CK T1548.005](https://attack.mitre.org/techniques/T1548/005/)
- [MITRE ATT&CK T1530](https://attack.mitre.org/techniques/T1530/)
