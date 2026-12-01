---
title: FunctionService.UpdateFunction
description: "Updates the code, environment, trigger, or runtime service account of an existing Cloud Function."
tactics:
  - execution
  - persistence
  - privilege-escalation
techniques:
  - T1648
  - T1546
csp: GCP
service: GCP - Cloud Functions
tags: ["GCP", "Cloud Functions"]
reviewNote: "Full audit reviewed: November 30, 2026 (Google Cloud docs & MITRE ATT&CK v19.1 cross-cloud parity pass). Sample is synthetic; exact v2 FunctionService.UpdateFunction LRO fields await lab capture."
---

### Event

`google.cloud.functions.v2.FunctionService.UpdateFunction` (and Gen 1 `google.cloud.functions.v1.CloudFunctionsService.UpdateFunction`) replaces the source archive, entry point, environment variables, secrets references, or attached runtime service account of an existing Cloud Function. Updating an already-attached function inherits its existing service account (requiring `cloudfunctions.functions.update` and [iam.serviceAccounts.actAs](/events/gcp-iam-serviceaccounts-actas/) on that service account) and preserves existing Eventarc, Pub/Sub, or HTTP triggers.

### Security Context

Trojanizing an existing production Cloud Function lets an attacker run arbitrary code (`T1648`), establish stealthy trigger-driven persistence (`T1546`, GCP parity with AWS `lambda:UpdateFunctionCode20150331v2`), and escalate privileges by executing under the function's inherited or swapped runtime service account while blending into expected traffic and VPC connector access. Routine CI/CD releases call `UpdateFunction` frequently, so compare callers against approved deployment pipelines.

### Log Source

Google Cloud Audit Logs (**Admin Activity**, `cloudaudit.googleapis.com%2Factivity`) with `protoPayload.serviceName: cloudfunctions.googleapis.com` and `protoPayload.methodName: google.cloud.functions.v2.FunctionService.UpdateFunction` (monitor Gen 1 `v1.CloudFunctionsService.UpdateFunction` too). Admin Activity logs are always enabled in `_Required`. Cloud Functions audit logs record the updated `buildConfig.source` location and `updateMask` while omitting secret values; correlate `operation.id` to `operation.last: true` (`DONE`).

### Key Fields

| Field | Investigation value |
| --- | --- |
| `protoPayload.authenticationInfo.principalEmail` | Identity modifying the Cloud Function (alert on human accounts modifying CI/CD-owned functions). |
| `protoPayload.resourceName` | Target function path (`projects/{project}/locations/{loc}/functions/{fn}`). |
| `protoPayload.request.updateMask` | Which function properties changed (`buildConfig.source`, `serviceConfig.serviceAccountEmail`, `serviceConfig.ingressSettings`). |
| `protoPayload.request.function.buildConfig.source`, `protoPayload.request.function.serviceConfig.serviceAccountEmail` | New source bundle URI and runtime service account. |
| `protoPayload.authorizationInfo`, `protoPayload.status` | Checked `cloudfunctions.functions.update` and `iam.serviceAccounts.actAs` permissions plus outcome. |
| `operation.id`, `operation.first`, `protoPayload.requestMetadata.callerIp`, `timestamp` | LRO correlation ID, source IP, and update time. |

### What to Investigate

1. Confirm the update completed (`operation.last: true`) and diff the newly uploaded source bundle (`buildConfig.source.storageSource`) against the last known-good Git commit or Cloud Build artifact.
2. Check whether `serviceConfig.serviceAccountEmail`, `serviceConfig.secretEnvironmentVariables`, or `serviceConfig.ingressSettings` changed — adding a secret reference or switching to `ALLOW_ALL` significantly widens blast radius.
3. Inspect companion [FunctionService.CreateFunction](/events/gcp-cloudfunctions-createfunction/), [CloudBuild.CreateBuild](/events/gcp-cloudbuild-createbuild/), and Cloud Run revision logs triggered by the v2 update.
4. Pivot on the function's runtime `serviceAccountEmail` in Cloud Audit Logs after `timestamp` to detect unexpected API calls or secret access from the backdoored code.

### Sample Event

**Synthetic scenario.** `draco@fantasticlogs.cloud` updates existing production Cloud Function `billing-webhook-handler` (`updateMask: "buildConfig.source"`) with a new zip archive in Cloud Storage while keeping its attached `occamy-pipeline` service account. Neither build completion nor the contents of the zip archive are shown in this `first: true` LRO record. Exact v2 LRO fields remain unverified against a live lab capture.

```json
{
  "protoPayload": {
    "@type": "type.googleapis.com/google.cloud.audit.AuditLog",
    "authenticationInfo": {
      "principalEmail": "draco@fantasticlogs.cloud"
    },
    "requestMetadata": {
      "callerIp": "203.0.113.66",
      "callerSuppliedUserAgent": "google-cloud-sdk gcloud/505.0.0 command/gcloud.functions.deploy invocation-id/90000000000000000000020000000011 environment/None environment-version/None client-os/LINUX client-os-ver/(6,1,0) client-pltf-arch/x86_64 interactive/False from-script/False python/3.11.9 term/xterm-256color (Linux 6.1.0-25-cloud-amd64),gzip(gfe)",
      "requestAttributes": {
        "time": "2026-04-16T08:48:33.110000000Z",
        "auth": {}
      },
      "destinationAttributes": {}
    },
    "serviceName": "cloudfunctions.googleapis.com",
    "methodName": "google.cloud.functions.v2.FunctionService.UpdateFunction",
    "authorizationInfo": [
      {
        "resource": "projects/fantasticlogs-prod/locations/us-central1/functions/billing-webhook-handler",
        "permission": "cloudfunctions.functions.update",
        "granted": true,
        "resourceAttributes": {}
      },
      {
        "resource": "projects/-/serviceAccounts/occamy-pipeline@fantasticlogs-prod.iam.gserviceaccount.com",
        "permission": "iam.serviceAccounts.actAs",
        "granted": true,
        "resourceAttributes": {}
      }
    ],
    "resourceName": "projects/fantasticlogs-prod/locations/us-central1/functions/billing-webhook-handler",
    "request": {
      "@type": "type.googleapis.com/google.cloud.functions.v2.UpdateFunctionRequest",
      "updateMask": "buildConfig.source",
      "function": {
        "name": "projects/fantasticlogs-prod/locations/us-central1/functions/billing-webhook-handler",
        "buildConfig": {
          "runtime": "python312",
          "entryPoint": "handle_webhook",
          "source": {
            "storageSource": {
              "bucket": "gcf-v2-sources-555123456789-us-central1",
              "object": "billing-webhook-handler/patched-source.zip"
            }
          }
        },
        "serviceConfig": {
          "serviceAccountEmail": "occamy-pipeline@fantasticlogs-prod.iam.gserviceaccount.com"
        }
      }
    }
  },
  "insertId": "evt020000000011",
  "resource": {
    "type": "audited_resource",
    "labels": {
      "project_id": "fantasticlogs-prod",
      "service": "cloudfunctions.googleapis.com",
      "method": "google.cloud.functions.v2.FunctionService.UpdateFunction"
    }
  },
  "timestamp": "2026-04-16T08:48:33.310000Z",
  "severity": "NOTICE",
  "logName": "projects/fantasticlogs-prod/logs/cloudaudit.googleapis.com%2Factivity",
  "operation": {
    "id": "projects/fantasticlogs-prod/locations/us-central1/operations/synthetic-gcf-op-0011",
    "producer": "cloudfunctions.googleapis.com",
    "first": true
  },
  "receiveTimestamp": "2026-04-16T08:48:33.610000Z"
}
```

### Sources

- [Cloud Functions v2 API: projects.locations.functions.patch](https://docs.cloud.google.com/functions/docs/reference/rest/v2/projects.locations.functions/patch)
- [Cloud Functions Audit Logging](https://docs.cloud.google.com/functions/docs/monitoring/audit-logging)
- [MITRE ATT&CK T1648](https://attack.mitre.org/techniques/T1648/)
- [MITRE ATT&CK T1546](https://attack.mitre.org/techniques/T1546/)
