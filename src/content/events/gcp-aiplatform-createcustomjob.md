---
title: "Vertex AI: JobService.CreateCustomJob"
description: "Launches a Google Cloud Vertex AI custom training container job capable of running arbitrary images under a custom GCP Service Account."
tactics:
  - execution
  - privilege-escalation
  - impact
techniques:
  - T1610
  - T1548.005
  - T1496.001
csp: GCP
service: GCP - Vertex AI
tags: ["GCP", "Vertex AI", "AI Security", "Containers"]
reviewNote: "Full audit reviewed: November 30, 2026 (Google Cloud docs & MITRE ATT&CK v19.1). Sample is synthetic; Vertex AI JobService.CreateCustomJob jobSpec request serialization awaits lab capture."
---

### Event

Submits a Vertex AI serverless custom training job (`google.cloud.aiplatform.v1.JobService.CreateCustomJob`) that executes an arbitrary Docker container image (`workerPoolSpecs[].containerSpec.imageUri`, `command`, `args`) on managed Google CPU/GPU infrastructure using a specified GCP Service Account (`jobSpec.serviceAccount`)—and can mount private VPC peering networks (`jobSpec.network`) or read private GCS training datasets and models. Companion `EndpointService.DeployModel` similarly deploys container images behind managed HTTPS inference endpoints.

### Security Context

Vertex AI `CreateCustomJob` is a lesser-known serverless container execution, privilege-escalation, and GPU compute-hijacking vector (`T1610`, `T1548.005`, `T1496.001`) that frequently slips past detections built solely around Compute Engine, Cloud Run, and Cloud Functions. An attacker holding `aiplatform.customJobs.create` and `iam.serviceAccounts.actAs` can run a short-lived custom container under a privileged ML/data service account—with zero persistent VM left behind—to harvest metadata-server OAuth tokens, access GCS training corpora, or run GPU miners across multiple worker replicas. MLOps pipelines run training jobs regularly, so alert on unfamiliar public container registries (`docker.io/...`), inline shell `command` overrides (`["/bin/sh", "-c", ...]`), non-ML callers, or unexpected `serviceAccount` targets.

### Log Source

Google Cloud Audit Logs (**Admin Activity**, always enabled, `cloudaudit.googleapis.com%2Factivity`) with `protoPayload.serviceName: aiplatform.googleapis.com` and `protoPayload.methodName: google.cloud.aiplatform.v1.JobService.CreateCustomJob` (also monitor `EndpointService.DeployModel` and `PipelineService.CreateTrainingPipeline`).

### Key Fields

| Field | Investigation value |
| --- | --- |
| `protoPayload.methodName` | Submits a Vertex AI custom container job (`google.cloud.aiplatform.v1.JobService.CreateCustomJob`). |
| `protoPayload.request.customJob.jobSpec.serviceAccount` | Service account executing inside the training container; check for `actAs` escalation. |
| `protoPayload.request.customJob.jobSpec.workerPoolSpecs` | Exposes `containerSpec.imageUri` (watch untrusted external registries!), `command`/`args`, `machineSpec`, and `replicaCount`. |
| `protoPayload.authenticationInfo.principalEmail` | Identity submitting the training job; distinguish Vertex Pipelines/CI from interactive human callers. |
| `protoPayload.requestMetadata.callerIp` | Source IP submitting the job; correlate with `callerSuppliedUserAgent`. |
| `timestamp` | Job submission time; correlate with immediate GCS reads or IAM calls by `jobSpec.serviceAccount`. |

### What to Investigate

1. Inspect `workerPoolSpecs[].containerSpec` (`imageUri`, `command`, `args`) for untrusted container images or obfuscated shell one-liners, and check `machineSpec` / `replicaCount` for GPU cryptojacking.
2. Verify whether `jobSpec.serviceAccount` holds broader permissions than `principalEmail` ([ActAs](/events/gcp-iam-serviceaccounts-actas/) privilege escalation) and audit GCS/Secret Manager reads by that service account right after `timestamp`.
3. Check for companion AI/container abuse: [Vertex AI Workbench launches](/events/gcp-aiplatform-createinstance/), [Artifact Registry image pushes](/events/gcp-artifactregistry-uploadartifact/), [Cloud Build jobs](/events/gcp-cloudbuild-createbuild/), and [Cloud Run deployments](/events/gcp-run-services-create/).
4. Restrict Vertex AI custom jobs to pull exclusively from internal Artifact Registry repositories and use least-privilege job-specific service accounts.

### Sample Event

**Synthetic scenario.** `draco@fantasticlogs.cloud` submits a Vertex AI custom job (`job-model-export-01`) running a public container image with an inline `/bin/sh` command under privileged service account `ml-prod-admin@fantasticlogs-prod.iam.gserviceaccount.com`. Exact `jobSpec` field serialization remains unverified against a live lab capture.

```json
{
  "protoPayload": {
    "@type": "type.googleapis.com/google.cloud.audit.AuditLog",
    "authenticationInfo": {
      "principalEmail": "draco@fantasticlogs.cloud"
    },
    "requestMetadata": {
      "callerIp": "203.0.113.66",
      "callerSuppliedUserAgent": "google-cloud-sdk gcloud/515.0.0 command/gcloud.ai.custom-jobs.create python/3.12.7 Linux/6.8.0-1015-gcp",
      "requestAttributes": {
        "time": "2026-04-16T10:41:22.110000000Z",
        "auth": {}
      },
      "destinationAttributes": {}
    },
    "serviceName": "aiplatform.googleapis.com",
    "methodName": "google.cloud.aiplatform.v1.JobService.CreateCustomJob",
    "authorizationInfo": [
      {
        "resource": "projects/fantasticlogs-prod/locations/us-central1",
        "permission": "aiplatform.customJobs.create",
        "granted": true
      },
      {
        "resource": "projects/-/serviceAccounts/ml-prod-admin@fantasticlogs-prod.iam.gserviceaccount.com",
        "permission": "iam.serviceAccounts.actAs",
        "granted": true
      }
    ],
    "resourceName": "projects/fantasticlogs-prod/locations/us-central1/customJobs/6849201374859201536",
    "request": {
      "@type": "type.googleapis.com/google.cloud.aiplatform.v1.CreateCustomJobRequest",
      "parent": "projects/fantasticlogs-prod/locations/us-central1",
      "customJob": {
        "displayName": "job-model-export-01",
        "jobSpec": {
          "serviceAccount": "ml-prod-admin@fantasticlogs-prod.iam.gserviceaccount.com",
          "workerPoolSpecs": [
            {
              "machineSpec": {
                "machineType": "n1-standard-8"
              },
              "replicaCount": "1",
              "containerSpec": {
                "imageUri": "docker.io/library/alpine:latest",
                "command": [
                  "/bin/sh",
                  "-c",
                  "wget -qO- --header=\"Metadata-Flavor: Google\" http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token"
                ]
              }
            }
          ]
        }
      }
    },
    "status": {}
  },
  "insertId": "evt030000000013",
  "resource": {
    "type": "audited_resource",
    "labels": {
      "project_id": "fantasticlogs-prod",
      "method": "google.cloud.aiplatform.v1.JobService.CreateCustomJob",
      "service": "aiplatform.googleapis.com"
    }
  },
  "timestamp": "2026-04-16T10:41:22.390000Z",
  "severity": "NOTICE",
  "logName": "projects/fantasticlogs-prod/logs/cloudaudit.googleapis.com%2Factivity",
  "receiveTimestamp": "2026-04-16T10:41:22.910000Z"
}
```

### Sources

- [Google Cloud Vertex AI API: customJobs.create](https://cloud.google.com/vertex-ai/docs/reference/rest/v1/projects.locations.customJobs/create)
- [Vertex AI Audit Logging](https://cloud.google.com/vertex-ai/docs/general/audit-logging)
- [MITRE ATT&CK T1610](https://attack.mitre.org/techniques/T1610/)
- [MITRE ATT&CK T1548.005](https://attack.mitre.org/techniques/T1548/005/)
- [MITRE ATT&CK T1496.001](https://attack.mitre.org/techniques/T1496/001/)
