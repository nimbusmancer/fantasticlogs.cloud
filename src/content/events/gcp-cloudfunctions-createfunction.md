---
title: FunctionService.CreateFunction
description: "Deploys a new Cloud Run function (Cloud Functions v2) with an attached runtime service account and trigger."
tactics:
  - execution
  - privilege-escalation
  - persistence
techniques:
  - T1648
  - T1548.005
  - T1546
csp: GCP
service: GCP - Cloud Functions
tags: ["GCP", "Cloud Functions"]
reviewNote: "Full audit reviewed: November 30, 2026 (Google Cloud docs & MITRE ATT&CK v19.1). Sample is synthetic; exact v2 FunctionService.CreateFunction LRO and source fields await lab capture."
---

### Event

`google.cloud.functions.v2.FunctionService.CreateFunction` (and legacy Gen 1 `google.cloud.functions.v1.CloudFunctionsService.CreateFunction`) deploys a new serverless Cloud Function running arbitrary attacker- or developer-supplied code under a configured runtime service account (`serviceConfig.serviceAccountEmail`). Deploying requires `cloudfunctions.functions.create` plus [iam.serviceAccounts.actAs](/events/gcp-iam-serviceaccounts-actas/) on the attached runtime service account (which defaults to the Compute Engine default service account if omitted).

### Security Context

Deploying a Cloud Function attached to a higher-privileged service account is one of the most well-known GCP privilege-escalation and serverless execution paths (`T1648`, `T1548.005`, GCP parity with AWS `lambda:CreateFunction20150331`). Pairing the function with an HTTP trigger (`ingressSettings: ALLOW_ALL`) and an `allUsers` `roles/run.invoker` policy creates an unauthenticated remote backdoor (`T1546`) that exfiltrates OAuth tokens from the metadata server on demand. Routine CI/CD deployments invoke the same API.

### Log Source

Google Cloud Audit Logs (**Admin Activity**, `cloudaudit.googleapis.com%2Factivity`) with `protoPayload.serviceName: cloudfunctions.googleapis.com` and `protoPayload.methodName: google.cloud.functions.v2.FunctionService.CreateFunction` (monitor Gen 1 `v1.CloudFunctionsService.CreateFunction` too). Admin Activity logs are always enabled in `_Required`. Because deployment is a long-running operation backed by Cloud Build and Cloud Run, correlate `operation.id` to `operation.last: true` (`DONE`) and inspect companion Cloud Build / Cloud Run logs.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `protoPayload.authenticationInfo.principalEmail` | Identity deploying the new Cloud Function. |
| `protoPayload.resourceName`, `protoPayload.request.functionId` | Target project, region, and function name. |
| `protoPayload.request.function.serviceConfig.serviceAccountEmail` | Runtime service account attached to the function — primary `actAs` privilege-escalation pivot. |
| `protoPayload.request.function.serviceConfig.ingressSettings`, `protoPayload.request.function.buildConfig.runtime` | Network exposure (`ALLOW_ALL` vs. `ALLOW_INTERNAL_ONLY`) and execution runtime. |
| `protoPayload.request.function.buildConfig.source` | Uploaded source archive bucket/object or repository reference for code forensics. |
| `protoPayload.authorizationInfo`, `protoPayload.status` | Checked `cloudfunctions.functions.create` and `iam.serviceAccounts.actAs` permissions plus outcome. |
| `operation.id`, `operation.first`, `protoPayload.requestMetadata.callerIp`, `timestamp` | LRO correlation ID, source IP, and deployment time. |

### What to Investigate

1. Confirm deployment completed (`operation.last: true`) and inspect the source archive in Cloud Storage (`buildConfig.source.storageSource`) or Artifact Registry to review the deployed code.
2. Compare `principalEmail` with `serviceConfig.serviceAccountEmail` (and check companion [iam.serviceAccounts.actAs](/events/gcp-iam-serviceaccounts-actas/)) to determine whether the caller escalated into a more privileged service account.
3. Check whether `roles/run.invoker` or `roles/cloudfunctions.invoker` was granted to `allUsers` immediately afterward, exposing an unauthenticated HTTP backdoor.
4. Pivot on `serviceConfig.serviceAccountEmail` in Cloud Audit Logs and Cloud Function execution logs after deployment to see if the function ran and accessed GCP APIs; also check [FunctionService.UpdateFunction](/events/gcp-cloudfunctions-updatefunction/) for modifications to existing functions.

### Sample Event

**Synthetic scenario.** `draco@fantasticlogs.cloud` deploys Cloud Functions v2 function `health-probe-sync` in `us-central1` attached to `phoenix-backup@fantasticlogs-prod.iam.gserviceaccount.com` with `ingressSettings: ALLOW_ALL`. Neither build completion, function code contents, `allUsers` invoker binding, nor runtime API calls are shown in this `first: true` LRO record. Exact v2 LRO response fields remain unverified against a live lab capture.

```json
{
  "protoPayload": {
    "@type": "type.googleapis.com/google.cloud.audit.AuditLog",
    "authenticationInfo": {
      "principalEmail": "draco@fantasticlogs.cloud"
    },
    "requestMetadata": {
      "callerIp": "203.0.113.66",
      "callerSuppliedUserAgent": "google-cloud-sdk gcloud/505.0.0 command/gcloud.functions.deploy invocation-id/90000000000000000000020000000010 environment/None environment-version/None client-os/LINUX client-os-ver/(6,1,0) client-pltf-arch/x86_64 interactive/False from-script/False python/3.11.9 term/xterm-256color (Linux 6.1.0-25-cloud-amd64),gzip(gfe)",
      "requestAttributes": {
        "time": "2026-04-16T08:41:20.110000000Z",
        "auth": {}
      },
      "destinationAttributes": {}
    },
    "serviceName": "cloudfunctions.googleapis.com",
    "methodName": "google.cloud.functions.v2.FunctionService.CreateFunction",
    "authorizationInfo": [
      {
        "resource": "projects/fantasticlogs-prod/locations/us-central1/functions/health-probe-sync",
        "permission": "cloudfunctions.functions.create",
        "granted": true,
        "resourceAttributes": {}
      },
      {
        "resource": "projects/-/serviceAccounts/phoenix-backup@fantasticlogs-prod.iam.gserviceaccount.com",
        "permission": "iam.serviceAccounts.actAs",
        "granted": true,
        "resourceAttributes": {}
      }
    ],
    "resourceName": "projects/fantasticlogs-prod/locations/us-central1/functions/health-probe-sync",
    "request": {
      "@type": "type.googleapis.com/google.cloud.functions.v2.CreateFunctionRequest",
      "parent": "projects/fantasticlogs-prod/locations/us-central1",
      "functionId": "health-probe-sync",
      "function": {
        "buildConfig": {
          "runtime": "python312",
          "entryPoint": "handler",
          "source": {
            "storageSource": {
              "bucket": "gcf-v2-sources-555123456789-us-central1",
              "object": "health-probe-sync/function-source.zip"
            }
          }
        },
        "serviceConfig": {
          "serviceAccountEmail": "phoenix-backup@fantasticlogs-prod.iam.gserviceaccount.com",
          "ingressSettings": "ALLOW_ALL"
        }
      }
    }
  },
  "insertId": "evt020000000010",
  "resource": {
    "type": "audited_resource",
    "labels": {
      "project_id": "fantasticlogs-prod",
      "service": "cloudfunctions.googleapis.com",
      "method": "google.cloud.functions.v2.FunctionService.CreateFunction"
    }
  },
  "timestamp": "2026-04-16T08:41:20.310000Z",
  "severity": "NOTICE",
  "logName": "projects/fantasticlogs-prod/logs/cloudaudit.googleapis.com%2Factivity",
  "operation": {
    "id": "projects/fantasticlogs-prod/locations/us-central1/operations/synthetic-gcf-op-0010",
    "producer": "cloudfunctions.googleapis.com",
    "first": true
  },
  "receiveTimestamp": "2026-04-16T08:41:20.610000Z"
}
```

### Sources

- [Cloud Functions v2 API: projects.locations.functions.create](https://docs.cloud.google.com/functions/docs/reference/rest/v2/projects.locations.functions/create)
- [Cloud Functions Audit Logging](https://docs.cloud.google.com/functions/docs/monitoring/audit-logging)
- [MITRE ATT&CK T1648](https://attack.mitre.org/techniques/T1648/)
- [MITRE ATT&CK T1548.005](https://attack.mitre.org/techniques/T1548/005/)
- [MITRE ATT&CK T1546](https://attack.mitre.org/techniques/T1546/)
