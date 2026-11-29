---
title: google.iam.admin.v1.SetIAMPolicy
description: "Replaces the IAM allow policy governing who can impersonate or manage a GCP service account."
tactics:
  - persistence
  - privilege-escalation
techniques:
  - T1098.003
csp: GCP
service: GCP - IAM
tags: ["GCP", "IAM"]
reviewNote: "Full audit reviewed: November 28, 2026 (Google Cloud docs & MITRE ATT&CK v19.1). Sample is synthetic; exact service-account SetIAMPolicy serviceData nesting awaits lab capture."
---

### Event

`google.iam.admin.v1.SetIAMPolicy` replaces the resource-level IAM allow policy attached directly to a **service account** (unlike Resource Manager `SetIamPolicy` / [add-iam-policy-binding](/events/gcp-add-iam-policy-binding/), which modifies project/folder/org policies). A service account's IAM policy controls **who can act as, impersonate, or manage that service account** — such as `roles/iam.serviceAccountTokenCreator`, `roles/iam.serviceAccountUser`, `roles/iam.serviceAccountKeyAdmin`, or `roles/iam.workloadIdentityUser`.

### Security Context

Granting `roles/iam.serviceAccountTokenCreator`, `roles/iam.serviceAccountUser`, or `roles/iam.workloadIdentityUser` on a high-privilege service account to an external Google account, attacker-controlled service account, or external Workload Identity Pool establishes quiet cross-account persistence and privilege escalation (`T1098.003`) without editing project-level IAM policies. Effective access depends on the target service account's own roles elsewhere, IAM Conditions, `constraints/iam.allowedPolicyMemberDomains`, and whether the account stays enabled.

### Log Source

Google Cloud Audit Logs (**Admin Activity**, `cloudaudit.googleapis.com%2Factivity`) with `protoPayload.serviceName: iam.googleapis.com` and `protoPayload.methodName: google.iam.admin.v1.SetIAMPolicy`. Admin Activity logs are always enabled in `_Required`. Inspect `protoPayload.serviceData.policyDelta.bindingDeltas` alongside full submitted and returned `bindings`.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `protoPayload.authenticationInfo.principalEmail` | Identity modifying the service account's IAM allow policy. |
| `resource.labels.email_id`, `protoPayload.request.resource` | Target service account whose trust/impersonation policy was changed. |
| `protoPayload.serviceData.policyDelta.bindingDeltas` | Concise `ADD`/`REMOVE` deltas (`role`, `member`, `condition`) — watch for `serviceAccountTokenCreator`, `serviceAccountUser`, `workloadIdentityUser`. |
| `protoPayload.request.policy.bindings`, `protoPayload.response.bindings` | Full submitted and returned policy bindings; verify no existing controls were overwritten. |
| `protoPayload.authorizationInfo`, `protoPayload.status` | Checked `iam.serviceAccounts.setIamPolicy` permission and any failure status. |
| `protoPayload.requestMetadata.callerIp`, `protoPayload.requestMetadata.callerSuppliedUserAgent` | Source IP and CLI/API client context. |
| `timestamp`, `logName`, `insertId` | Event time, Admin Activity stream, and deduplication ID. |

### What to Investigate

1. Confirm the outcome and verify caller, target service account, and timing against approved IAM/IaC workflows; inspect `bindingDeltas` for external domains, personal `@gmail.com` accounts, or `principalSet://` Workload Identity subjects.
2. Audit the target service account's (`resource.labels.email_id`) effective IAM roles across all projects, folders, and organizations to measure blast radius.
3. Search after `timestamp` for [generateAccessToken](/events/gcp-generateaccesstoken/), [iam.serviceAccounts.signJwt](/events/gcp-iam-serviceaccounts-signjwt/), [google.iam.admin.v1.CreateServiceAccountKey](/events/gcp-google-iam-admin-v1-createserviceaccountkey/), or [compute.instances.setServiceAccount](/events/gcp-compute-instances-setserviceaccount/) calls from the newly added principal.
4. Check whether `constraints/iam.allowedPolicyMemberDomains` should have blocked external domain principals on this project or organization.

### Sample Event

**Synthetic scenario.** `draco@fantasticlogs.cloud` grants `roles/iam.serviceAccountTokenCreator` on `occamy-pipeline@fantasticlogs-prod.iam.gserviceaccount.com` to external account `user:draco-malfoy-666@gmail.com`. Because `SetIAMPolicy` replaces the full policy, this single-binding illustration assumes no prior bindings existed; no subsequent impersonation or token use is shown. Exact field presence remains unverified against a live lab capture.

```json
{
  "protoPayload": {
    "@type": "type.googleapis.com/google.cloud.audit.AuditLog",
    "authenticationInfo": {
      "principalEmail": "draco@fantasticlogs.cloud"
    },
    "requestMetadata": {
      "callerIp": "203.0.113.66",
      "callerSuppliedUserAgent": "google-cloud-sdk gcloud/505.0.0 command/gcloud.iam.service-accounts.add-iam-policy-binding invocation-id/90000000000000000000001111110100 environment/None environment-version/None client-os/LINUX client-os-ver/(6,1,0) client-pltf-arch/x86_64 interactive/False from-script/False python/3.11.9 term/xterm-256color (Linux 6.1.0-25-cloud-amd64),gzip(gfe)",
      "requestAttributes": {
        "time": "2026-04-15T13:35:42.221987654Z",
        "auth": {}
      },
      "destinationAttributes": {}
    },
    "serviceName": "iam.googleapis.com",
    "methodName": "google.iam.admin.v1.SetIAMPolicy",
    "authorizationInfo": [
      {
        "resource": "projects/-/serviceAccounts/100000000000000000001",
        "permission": "iam.serviceAccounts.setIamPolicy",
        "granted": true,
        "resourceAttributes": {
          "service": "iam.googleapis.com",
          "name": "projects/-/serviceAccounts/100000000000000000001",
          "type": "iam.googleapis.com/ServiceAccount"
        }
      }
    ],
    "resourceName": "projects/-/serviceAccounts/100000000000000000001",
    "request": {
      "@type": "type.googleapis.com/google.iam.v1.SetIamPolicyRequest",
      "resource": "projects/-/serviceAccounts/occamy-pipeline@fantasticlogs-prod.iam.gserviceaccount.com",
      "policy": {
        "version": 1,
        "bindings": [
          {
            "role": "roles/iam.serviceAccountTokenCreator",
            "members": [
              "user:draco-malfoy-666@gmail.com"
            ]
          }
        ],
        "etag": "QndTQU1QTEVldGFnMTAxMDA9"
      }
    },
    "response": {
      "@type": "type.googleapis.com/google.iam.v1.Policy",
      "version": 1,
      "bindings": [
        {
          "role": "roles/iam.serviceAccountTokenCreator",
          "members": [
            "user:draco-malfoy-666@gmail.com"
          ]
        }
      ],
      "etag": "QndTQU1QTEVldGFnMTAxMDE9"
    },
    "serviceData": {
      "@type": "type.googleapis.com/google.iam.v1.logging.AuditData",
      "policyDelta": {
        "bindingDeltas": [
          {
            "action": "ADD",
            "role": "roles/iam.serviceAccountTokenCreator",
            "member": "user:draco-malfoy-666@gmail.com"
          }
        ]
      }
    }
  },
  "insertId": "evt001111110100",
  "resource": {
    "type": "service_account",
    "labels": {
      "email_id": "occamy-pipeline@fantasticlogs-prod.iam.gserviceaccount.com",
      "project_id": "fantasticlogs-prod",
      "unique_id": "100000000000000000001"
    }
  },
  "timestamp": "2026-04-15T13:35:42.421987Z",
  "severity": "NOTICE",
  "logName": "projects/fantasticlogs-prod/logs/cloudaudit.googleapis.com%2Factivity",
  "receiveTimestamp": "2026-04-15T13:35:42.821987Z"
}
```

### Sources

- [IAM API: projects.serviceAccounts.setIamPolicy](https://docs.cloud.google.com/iam/docs/reference/rest/v1/projects.serviceAccounts/setIamPolicy)
- [Managing Access to Service Accounts](https://docs.cloud.google.com/iam/docs/service-account-permissions)
- [IAM Audit Logging](https://docs.cloud.google.com/iam/docs/audit-logging)
- [MITRE ATT&CK T1098.003](https://attack.mitre.org/techniques/T1098/003/)
