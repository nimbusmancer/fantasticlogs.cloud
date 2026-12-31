---
title: KeyManagementService.SetIamPolicy
description: "Modifies IAM bindings on a Google Cloud KMS key ring or cryptographic key, potentially granting external decryption or key-destruction rights."
tactics:
  - persistence
  - privilege-escalation
techniques:
  - T1098.003
csp: GCP
service: GCP - Cloud KMS
tags: ["GCP", "Cloud KMS", "IAM", "Encryption"]
reviewNote: "Full audit reviewed: December 31, 2026 (Google Cloud KMS Audit Logging docs; MITRE ATT&CK v19.1). Sample is synthetic; Cloud KMS SetIamPolicy bindingDeltas nesting awaits lab capture."
---

### Event

Updates the resource-level IAM policy (`protoPayload.serviceName: cloudkms.googleapis.com`, unqualified short `protoPayload.methodName: SetIamPolicy`; RPC interface `google.iam.v1.IAMPolicy.SetIamPolicy`) on a Google Cloud KMS key ring or individual `CryptoKey`, adding or removing roles such as `roles/cloudkms.cryptoKeyDecrypter`, `roles/cloudkms.cryptoKeyEncrypterDecrypter`, `roles/cloudkms.admin`, or `roles/cloudkms.signerVerifier`. Resource-level KMS bindings can grant cryptographic permissions directly to external Google accounts, external-project service accounts, or `allAuthenticatedUsers` without modifying project-level IAM policies.

### Security Context

Granting `roles/cloudkms.cryptoKeyDecrypter` or `roles/cloudkms.admin` to an unauthorized or external identity on a CMEK key (`T1098.003`) is GCP's direct counterpart to AWS `kms:PutKeyPolicy` / `CreateGrant` and Azure `KeyVault/vaults/accessPolicies/write`. An attacker who copies or shares CMEK-encrypted GCS buckets, BigQuery tables, or persistent-disk snapshots into an external project needs `cryptoKeyDecrypter` access on the source KMS key to read the data—or `roles/cloudkms.admin` to schedule crypto-shredding via `DestroyCryptoKeyVersion`. IaC provisioning legitimately grants Google-managed service agents (`service-<num>@gs-project-accounts.iam.gserviceaccount.com`) CMEK permissions, so alert on human accounts, unfamiliar external principals, or `allUsers`/`allAuthenticatedUsers`.

### Log Source

Google Cloud Audit Logs (**Admin Activity**, always enabled, `cloudaudit.googleapis.com%2Factivity`) with `protoPayload.serviceName: cloudkms.googleapis.com` and unqualified short `protoPayload.methodName: SetIamPolicy` (do **not** filter on `google.cloud.kms.v1.KeyManagementService.SetIamPolicy`). Cloud KMS emits dedicated monitored resource types `cloudkms_cryptokey` (for CryptoKey policies) or `cloudkms_keyring` (for KeyRing policies). Inspect `protoPayload.serviceData.policyDelta.bindingDeltas[]` (or `request.policy.bindings[]`).

### Key Fields

| Field | Investigation value |
| --- | --- |
| `protoPayload.methodName` | Unqualified short KMS IAM policy update method (`SetIamPolicy`, paired with `serviceName: cloudkms.googleapis.com`). |
| `protoPayload.resourceName` | Exact KMS key ring or `cryptoKey` whose cryptographic access policy changed. |
| `protoPayload.authenticationInfo.principalEmail` | Actor modifying key permissions; distinguish Terraform/IaC principals from interactive callers. |
| `protoPayload.serviceData.policyDelta.bindingDeltas` | Exact added/removed `role` and `member` pairs (alert on external domains, `cryptoKeyDecrypter`, or `cloudkms.admin`). |
| `protoPayload.requestMetadata.callerIp` | Source IP submitting the KMS policy change; correlate with `callerSuppliedUserAgent`. |
| `timestamp` | Exact timestamp key access expanded; pivot forward into `Decrypt` Data Access logs if enabled. |

### What to Investigate

1. Inspect every `action: ADD` entry in `bindingDeltas` / `request.policy.bindings` for external user/service-account emails, `allUsers`, or `roles/cloudkms.admin` / `cryptoKeyDecrypter`.
2. Check which GCS buckets, BigQuery datasets, Cloud SQL instances, or Compute disks rely on the targeted CMEK `resourceName`.
3. Correlate with companion exfiltration or ransomware actions: [compute.snapshots.setIamPolicy](/events/gcp-compute-snapshots-setiampolicy/), [bigquery.tables.setIamPolicy](/events/gcp-bigquery-tables-setiampolicy/), [storage.objects.get](/events/gcp-storage-objects-get/), and [DestroyCryptoKeyVersion](/events/gcp-cloudkms-destroycryptokeyversion/).
4. Remove unauthorized IAM bindings from the KMS key immediately and inspect Cloud KMS `DATA_READ` logs (`Decrypt` / `AsymmetricDecrypt`) if enabled.

### Sample Event

**Synthetic scenario.** `draco@fantasticlogs.cloud` grants `roles/cloudkms.cryptoKeyDecrypter` on production CMEK `prod-data-cmek` to an external attacker service account (`exfil-reader@malfoy-ext-proj.iam.gserviceaccount.com`). Exact `serviceData.policyDelta` nesting remains unverified against a live lab capture.

```json
{
  "protoPayload": {
    "@type": "type.googleapis.com/google.cloud.audit.AuditLog",
    "authenticationInfo": {
      "principalEmail": "draco@fantasticlogs.cloud"
    },
    "requestMetadata": {
      "callerIp": "203.0.113.66",
      "callerSuppliedUserAgent": "google-cloud-sdk gcloud/515.0.0 command/gcloud.kms.keys.add-iam-policy-binding python/3.12.7 Linux/6.8.0-1015-gcp",
      "requestAttributes": {
        "time": "2026-04-16T10:18:09.110000000Z",
        "auth": {}
      },
      "destinationAttributes": {}
    },
    "serviceName": "cloudkms.googleapis.com",
    "methodName": "SetIamPolicy",
    "authorizationInfo": [
      {
        "resource": "projects/fantasticlogs-prod/locations/us-central1/keyRings/prod-keyring/cryptoKeys/prod-data-cmek",
        "permission": "cloudkms.cryptoKeys.setIamPolicy",
        "granted": true
      }
    ],
    "resourceName": "projects/fantasticlogs-prod/locations/us-central1/keyRings/prod-keyring/cryptoKeys/prod-data-cmek",
    "serviceData": {
      "@type": "type.googleapis.com/google.iam.v1.logging.AuditData",
      "policyDelta": {
        "bindingDeltas": [
          {
            "action": "ADD",
            "role": "roles/cloudkms.cryptoKeyDecrypter",
            "member": "serviceAccount:exfil-reader@malfoy-ext-proj.iam.gserviceaccount.com"
          }
        ]
      }
    },
    "status": {}
  },
  "insertId": "evt030000000006",
  "resource": {
    "type": "cloudkms_cryptokey",
    "labels": {
      "project_id": "fantasticlogs-prod",
      "location": "us-central1",
      "key_ring_id": "prod-keyring",
      "crypto_key_id": "prod-data-cmek"
    }
  },
  "timestamp": "2026-04-16T10:18:09.320000Z",
  "severity": "NOTICE",
  "logName": "projects/fantasticlogs-prod/logs/cloudaudit.googleapis.com%2Factivity",
  "receiveTimestamp": "2026-04-16T10:18:09.810000Z"
}
```

### Sources

- [Google Cloud KMS API: SetIamPolicy](https://cloud.google.com/kms/docs/reference/rpc/google.iam.v1#google.iam.v1.IAMPolicy.SetIamPolicy)
- [Cloud KMS Audit Logging](https://docs.cloud.google.com/kms/docs/audit-logging)
- [MITRE ATT&CK T1098.003](https://attack.mitre.org/techniques/T1098/003/)
