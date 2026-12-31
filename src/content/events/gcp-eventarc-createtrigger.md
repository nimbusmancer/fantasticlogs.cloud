---
title: Eventarc.CreateTrigger
description: "Creates a Google Cloud Eventarc trigger that automatically invokes a Cloud Run service, Cloud Function, or Workflow in response to Cloud Audit Log events."
tactics:
  - persistence
  - privilege-escalation
techniques:
  - T1546
csp: GCP
service: GCP - Eventarc
tags: ["GCP", "Eventarc", "Serverless"]
reviewNote: "Full audit reviewed: December 31, 2026 (Google Cloud Eventarc Audit Logging & REST v1 docs; MITRE ATT&CK v19.1). Sample is synthetic; Eventarc.CreateTrigger DATA_WRITE LRO and eventFilters request serialization await lab capture."
---

### Event

Creates a Google Cloud Eventarc trigger (`google.cloud.eventarc.v1.Eventarc.CreateTrigger`) routing matching Cloud Audit Log events (`google.cloud.audit.log.v1.written`, filtered by `serviceName` and `methodName`) or Pub/Sub/GCS events directly to a Cloud Run service, Cloud Function (2nd gen), or Cloud Workflow using a designated trigger `serviceAccount`.

### Security Context

Eventarc triggers create stealthy, self-healing, event-triggered serverless persistence (`T1546`)—GCP's modern equivalent of AWS EventBridge `PutRule` + `PutTargets` and Azure Automation webhooks. An adversary can register an Eventarc trigger watching for remediation events (for example, `SetIamPolicy` or `DeleteServiceAccountKey`) or routine admin activity that automatically fires a backdoor Cloud Run service or Cloud Function to re-grant IAM permissions, re-create keys, or beacon out newly created secrets. Legitimate event-driven apps and Cloud Functions 2nd gen deployments create Eventarc triggers frequently, so inspect `eventFilters` (especially Cloud Audit Log triggers watching `iam.googleapis.com` or `cloudresourcemanager.googleapis.com`), `destination`, and interactive callers.

### Log Source

Google Cloud Audit Logs (**Data Access — `DATA_WRITE`**, **disabled by default**, `cloudaudit.googleapis.com%2Fdata_access`, `severity: INFO`) with `protoPayload.serviceName: eventarc.googleapis.com` and `protoPayload.methodName: google.cloud.eventarc.v1.Eventarc.CreateTrigger` (monitor `UpdateTrigger` and `DeleteTrigger` as well). **Critical blind spot:** Google classifies `eventarc.triggers.create` (`UpdateTrigger` / `DeleteTrigger`) as **`DATA_WRITE`**, NOT Admin Activity—teams must explicitly enable `DATA_WRITE` Data Access audit logs on `eventarc.googleapis.com` (or `allServices`) and hold `roles/logging.privateLogViewer` to read them in `_Default`, or Eventarc persistence triggers go completely unlogged. Because `CreateTrigger` is also a Long-Running Operation (LRO), it emits paired start (`operation.first: true`) and completion (`operation.last: true`) records sharing `operation.id` (`operation.producer: "eventarc.googleapis.com"`).

### Key Fields

| Field | Investigation value |
| --- | --- |
| `protoPayload.methodName` | Creates an event-driven trigger (`google.cloud.eventarc.v1.Eventarc.CreateTrigger` in opt-in `DATA_WRITE` `%2Fdata_access` logs). |
| `protoPayload.request.trigger.eventFilters` | Exact event type, `serviceName`, and `methodName` that fires the payload (watch IAM/AuditLog triggers!). |
| `protoPayload.request.trigger.destination` | Target Cloud Run service, Cloud Function, or Workflow executed whenever the filter matches. |
| `protoPayload.request.trigger.serviceAccount` | Service account authorizing Eventarc delivery; check for `actAs` escalation. |
| `operation.id`, `operation.first` | LRO correlation ID (`operation.producer: "eventarc.googleapis.com"`); follow to `operation.last: true` to confirm trigger creation succeeded. |
| `protoPayload.authenticationInfo.principalEmail` | Principal registering the trigger; verify against IaC/CI deployment identities. |
| `protoPayload.requestMetadata.callerIp` | Source IP submitting the trigger; correlate with `callerSuppliedUserAgent`. |

### What to Investigate

1. Confirm trigger creation completed by correlating `operation.id` to `operation.last: true` (and confirm `DATA_WRITE` logging is enabled on `eventarc.googleapis.com` across production projects), then inspect `request.trigger.eventFilters`—triggers listening on `google.cloud.audit.log.v1.written` for IAM, KMS, or Secret Manager events are a prime indicator of self-healing persistence or credential interception (note that Eventarc audit-log triggers matching Data Access operations such as `AccessSecretVersion` only fire when Data Access audit logs are enabled for that service).
2. Inspect the target Cloud Run service ([run.Services.CreateService](/events/gcp-run-services-create/)) or Cloud Function ([FunctionService.CreateFunction](/events/gcp-cloudfunctions-createfunction/)) referenced in `destination`, plus its own attached runtime service account.
3. Check for companion event/cron persistence: [CloudScheduler.CreateJob](/events/gcp-cloudscheduler-createjob/) and [Pub/Sub CreateSubscription](/events/gcp-pubsub-createsubscription/).
4. Delete unauthorized triggers (`DeleteTrigger`) and inspect the backing auto-provisioned Pub/Sub topic/subscription before cleaning up IAM backdoors so the trigger cannot re-establish access during remediation!

### Sample Event

**Synthetic scenario.** With `DATA_WRITE` Data Access logging enabled on `eventarc.googleapis.com`, `draco@fantasticlogs.cloud` initiates creation (`operation.first: true`, `cloudaudit.googleapis.com%2Fdata_access`, `severity: INFO`) of Eventarc trigger `trg-rehydrate-iam` firing Cloud Run service `ops-helper-svc` whenever `SetIamPolicy` runs on `cloudresourcemanager.googleapis.com`. Completion (`operation.last: true`) is not shown in this start record. Exact `eventFilters` serialization remains unverified against a live lab capture.

```json
{
  "protoPayload": {
    "@type": "type.googleapis.com/google.cloud.audit.AuditLog",
    "authenticationInfo": {
      "principalEmail": "draco@fantasticlogs.cloud"
    },
    "requestMetadata": {
      "callerIp": "203.0.113.66",
      "callerSuppliedUserAgent": "google-cloud-sdk gcloud/515.0.0 command/gcloud.eventarc.triggers.create python/3.12.7 Linux/6.8.0-1015-gcp",
      "requestAttributes": {
        "time": "2026-04-16T10:47:19.120000000Z",
        "auth": {}
      },
      "destinationAttributes": {}
    },
    "serviceName": "eventarc.googleapis.com",
    "methodName": "google.cloud.eventarc.v1.Eventarc.CreateTrigger",
    "authorizationInfo": [
      {
        "resource": "projects/fantasticlogs-prod/locations/us-central1",
        "permission": "eventarc.triggers.create",
        "granted": true
      },
      {
        "resource": "projects/-/serviceAccounts/ops-helper-sa@fantasticlogs-prod.iam.gserviceaccount.com",
        "permission": "iam.serviceAccounts.actAs",
        "granted": true
      }
    ],
    "resourceName": "projects/fantasticlogs-prod/locations/us-central1/triggers/trg-rehydrate-iam",
    "request": {
      "@type": "type.googleapis.com/google.cloud.eventarc.v1.CreateTriggerRequest",
      "parent": "projects/fantasticlogs-prod/locations/us-central1",
      "triggerId": "trg-rehydrate-iam",
      "trigger": {
        "serviceAccount": "ops-helper-sa@fantasticlogs-prod.iam.gserviceaccount.com",
        "eventFilters": [
          {
            "attribute": "type",
            "value": "google.cloud.audit.log.v1.written"
          },
          {
            "attribute": "serviceName",
            "value": "cloudresourcemanager.googleapis.com"
          },
          {
            "attribute": "methodName",
            "value": "SetIamPolicy"
          }
        ],
        "destination": {
          "cloudRun": {
            "service": "ops-helper-svc",
            "region": "us-central1"
          }
        }
      }
    },
    "status": {}
  },
  "insertId": "evt030000000015",
  "resource": {
    "type": "audited_resource",
    "labels": {
      "project_id": "fantasticlogs-prod",
      "method": "google.cloud.eventarc.v1.Eventarc.CreateTrigger",
      "service": "eventarc.googleapis.com"
    }
  },
  "timestamp": "2026-04-16T10:47:19.360000Z",
  "severity": "INFO",
  "logName": "projects/fantasticlogs-prod/logs/cloudaudit.googleapis.com%2Fdata_access",
  "operation": {
    "id": "projects/fantasticlogs-prod/locations/us-central1/operations/operation-1776336439360-synthetic-ev-0015",
    "producer": "eventarc.googleapis.com",
    "first": true
  },
  "receiveTimestamp": "2026-04-16T10:47:19.890000Z"
}
```

### Sources

- [Google Cloud Eventarc API: projects.locations.triggers.create](https://cloud.google.com/eventarc/docs/reference/rest/v1/projects.locations.triggers/create)
- [Eventarc Audit Logging](https://cloud.google.com/eventarc/docs/audit-logging)
- [MITRE ATT&CK T1546](https://attack.mitre.org/techniques/T1546/)
