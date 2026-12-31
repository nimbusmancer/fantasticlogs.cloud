---
title: run.Services.CreateService
description: "Deploys a new serverless Cloud Run container service with an attached service account."
tactics:
  - execution
  - privilege-escalation
techniques:
  - T1610
  - T1548.005
csp: GCP
service: GCP - Cloud Run
tags: ["GCP", "Cloud Run"]
reviewNote: "Full audit reviewed: December 31, 2026 (Google Cloud Run Audit Logging & v2 REST API docs; MITRE ATT&CK v19.1). Sample is synthetic; exact Cloud Run v2 Services.CreateService audit fields await lab capture."
---

### Event

`google.cloud.run.v2.Services.CreateService` (and v1 `google.cloud.run.v1.Services.CreateService`) deploys a new serverless Cloud Run container service pulling an image from Artifact Registry (or an external public registry if not blocked by Binary Authorization / VPC-SC) and executing it under `template.serviceAccount`. Deploying requires `run.services.create` plus [iam.serviceAccounts.actAs](/events/gcp-iam-serviceaccounts-actas/) on the attached service account (defaulting to the Compute Engine default service account if omitted).

### Security Context

Deploying a container on Cloud Run lets an attacker run arbitrary Linux binaries or reverse shells serverlessly (`T1610`, GCP parity with AWS `ecs:RunTask`) and escalate privileges (`T1548.005`) by attaching a higher-privileged service account and reading OAuth tokens from `http://metadata.google.internal`. Pairing `CreateService` with `roles/run.invoker` granted to `allUsers` exposes an unauthenticated HTTPS command endpoint. Routine microservice deployments call the same API.

### Log Source

Google Cloud Audit Logs (**Admin Activity**, `cloudaudit.googleapis.com%2Factivity`, `resource.type: cloud_run_revision`) with `protoPayload.serviceName: run.googleapis.com` and `protoPayload.methodName: google.cloud.run.v2.Services.CreateService` (also monitor `v1.Services.CreateService`, `Services.UpdateService`, and `Jobs.CreateJob`/`RunJob`). Admin Activity logs are always enabled in `_Required`. **Audit LRO note:** Google's Cloud Run Audit Logging reference explicitly lists `CreateService` as *not* emitting split long-running audit log entries (`operation.first` / `operation.last`), even though the v2 REST/gRPC client returns a `google.longrunning.Operation` wrapper—do not gate SIEM rules on `operation.first` or `operation.last`. Inspect `template.containers[].image` and `template.serviceAccount`.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `protoPayload.authenticationInfo.principalEmail` | Identity deploying the Cloud Run service. |
| `protoPayload.resourceName`, `protoPayload.request.serviceId` | Target project, region, and service name (`resource.type: cloud_run_revision` carries `service_name`, `location`, and `project_id` labels). |
| `protoPayload.request.service.template.serviceAccount` | Attached runtime service account — primary `actAs` privilege-escalation pivot. |
| `protoPayload.request.service.template.containers` | Container `image` URI (watch for direct Docker Hub `docker.io` images or Artifact Registry remote-repository proxies mirroring external registries like `ghcr.io`), overridden `command`/`args`, and mounted secrets. |
| `protoPayload.request.service.ingress` | Network ingress exposure (`INGRESS_TRAFFIC_ALL` vs. internal-only). |
| `protoPayload.authorizationInfo`, `protoPayload.status` | Checked `run.services.create` and `iam.serviceAccounts.actAs` permissions plus outcome. |
| `protoPayload.requestMetadata.callerIp`, `protoPayload.requestMetadata.callerSuppliedUserAgent`, `timestamp` | Source IP, CLI/API client string, and deployment time. |

### What to Investigate

1. Inspect `template.containers[].image` and `command`/`args` — pulling images from external registries outside your project's Artifact Registry is a strong rogue-container indicator.
2. Compare `principalEmail` against `template.serviceAccount` (correlating [iam.serviceAccounts.actAs](/events/gcp-iam-serviceaccounts-actas/)) and check whether `roles/run.invoker` was granted to `allUsers` via `google.cloud.run.v2.Services.SetIamPolicy`.
3. Pivot on `template.serviceAccount` in Admin Activity and Data Access logs (plus Cloud Run container stdout/stderr logs) after `timestamp` to see what APIs the container called.
4. Check whether Binary Authorization should restrict Cloud Run to signed internal images.

### Sample Event

**Synthetic scenario.** `draco@fantasticlogs.cloud` deploys Cloud Run v2 service `ops-relay-svc` in `us-central1` running an external container image (`docker.io/draco666/relay:latest`) attached to `phoenix-backup@fantasticlogs-prod.iam.gserviceaccount.com` with `INGRESS_TRAFFIC_ALL`. Runtime HTTP invocations are not shown in this Admin Activity record. Exact optional response fields remain unverified against a live lab capture.

```json
{
  "protoPayload": {
    "@type": "type.googleapis.com/google.cloud.audit.AuditLog",
    "authenticationInfo": {
      "principalEmail": "draco@fantasticlogs.cloud"
    },
    "requestMetadata": {
      "callerIp": "203.0.113.66",
      "callerSuppliedUserAgent": "google-cloud-sdk gcloud/505.0.0 command/gcloud.run.deploy invocation-id/90000000000000000000020000000012 environment/None environment-version/None client-os/LINUX client-os-ver/(6,1,0) client-pltf-arch/x86_64 interactive/False from-script/False python/3.11.9 term/xterm-256color (Linux 6.1.0-25-cloud-amd64),gzip(gfe)",
      "requestAttributes": {
        "time": "2026-04-16T08:54:17.110000000Z",
        "auth": {}
      },
      "destinationAttributes": {}
    },
    "serviceName": "run.googleapis.com",
    "methodName": "google.cloud.run.v2.Services.CreateService",
    "authorizationInfo": [
      {
        "resource": "projects/fantasticlogs-prod/locations/us-central1/services/ops-relay-svc",
        "permission": "run.services.create",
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
    "resourceName": "projects/fantasticlogs-prod/locations/us-central1/services/ops-relay-svc",
    "request": {
      "@type": "type.googleapis.com/google.cloud.run.v2.CreateServiceRequest",
      "parent": "projects/fantasticlogs-prod/locations/us-central1",
      "serviceId": "ops-relay-svc",
      "service": {
        "ingress": "INGRESS_TRAFFIC_ALL",
        "template": {
          "serviceAccount": "phoenix-backup@fantasticlogs-prod.iam.gserviceaccount.com",
          "containers": [
            {
              "image": "docker.io/draco666/relay:latest"
            }
          ]
        }
      }
    }
  },
  "insertId": "evt020000000012",
  "resource": {
    "type": "cloud_run_revision",
    "labels": {
      "project_id": "fantasticlogs-prod",
      "service_name": "ops-relay-svc",
      "configuration_name": "ops-relay-svc",
      "revision_name": "ops-relay-svc-00001-abc",
      "location": "us-central1"
    }
  },
  "timestamp": "2026-04-16T08:54:17.310000Z",
  "severity": "NOTICE",
  "logName": "projects/fantasticlogs-prod/logs/cloudaudit.googleapis.com%2Factivity",
  "receiveTimestamp": "2026-04-16T08:54:17.610000Z"
}
```

### Sources

- [Cloud Run v2 API: projects.locations.services.create](https://docs.cloud.google.com/run/docs/reference/rest/v2/projects.locations.services/create)
- [Cloud Run Audit Logging](https://docs.cloud.google.com/run/docs/audit-logging)
- [MITRE ATT&CK T1610](https://attack.mitre.org/techniques/T1610/)
- [MITRE ATT&CK T1548.005](https://attack.mitre.org/techniques/T1548/005/)
