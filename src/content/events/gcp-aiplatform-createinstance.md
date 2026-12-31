---
title: "Vertex AI: NotebookService.CreateInstance"
description: "Provisions a Google Cloud Vertex AI Workbench JupyterLab VM instance with optional NVIDIA GPUs, startup scripts, and an attached GCP Service Account."
tactics:
  - defense-impairment
  - impact
  - privilege-escalation
techniques:
  - T1578.002
  - T1496.001
  - T1548.005
csp: GCP
service: GCP - Vertex AI
tags: ["GCP", "Vertex AI", "AI Security", "Cryptojacking"]
reviewNote: "Full audit reviewed: December 31, 2026 (Google Cloud Vertex AI Workbench v2 API & custom org-policy docs; MITRE ATT&CK v19.1). Sample is synthetic; Vertex AI Workbench v2 NotebookService.CreateInstance LRO and request.instance nesting await lab capture."
---

### Event

Creates a Vertex AI Workbench managed JupyterLab VM instance (`google.cloud.notebooks.v2.NotebookService.CreateInstance`, or legacy `v1` `CreateInstance`). A Workbench instance runs on Compute Engine with optional NVIDIA GPU accelerators (`acceleratorConfigs` on N1 shapes, or GPU-embedded `a2-*`/`g2-*` machine types), a custom startup script (`gceSetup.metadata["post-startup-script"]` in v2, or legacy v1 `postStartupScript`), an attached Google Cloud Service Account (`gceSetup.serviceAccounts[].email`), and a Google-managed HTTPS proxy URL (`proxyUri`) that gives browser-based root/Jupyter terminal access even when the VM has no public SSH access.

### Security Context

Vertex AI Workbench instances combine **shadow compute provisioning** (`T1578.002`), **GPU cryptojacking** (`T1496.001`), and **Service Account `actAs` privilege escalation** (`T1548.005`)—GCP's direct counterpart to Azure ML `workspaces/computes/write`. An attacker who holds `notebooks.instances.create` and `iam.serviceAccounts.actAs` on a high-privilege service account (even without `compute.instances.create`) can launch a Workbench instance attached to that service account, run an arbitrary `gceSetup.metadata["post-startup-script"]` (v1 `postStartupScript`) or open a Jupyter terminal over the Google proxy, and harvest fresh OAuth tokens straight from the metadata server. Data-science projects create Workbench notebooks legitimately, so alert on non-ML projects, high-cost GPU configs (`NVIDIA_TESLA_V100`/`A100`/`H100`, `a2-*`/`g2-*`), external `post-startup-script` URLs, or privileged attached service accounts.

### Log Source

Google Cloud Audit Logs (**Admin Activity**, always enabled, `cloudaudit.googleapis.com%2Factivity`) with `protoPayload.serviceName: notebooks.googleapis.com` and `protoPayload.methodName: google.cloud.notebooks.v2.NotebookService.CreateInstance` (also monitor `v1.NotebookService.CreateInstance` and `CreateRuntime`). Because `CreateInstance` is a Long-Running Operation (LRO) returning a `google.longrunning.Operation`, it emits paired start (`operation.first: true`) and completion (`operation.last: true`) audit entries sharing `operation.id` (`operation.producer: "notebooks.googleapis.com"`); correlate to `operation.last: true` to confirm provisioning succeeded.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `protoPayload.methodName` | Vertex AI Workbench instance creation (`google.cloud.notebooks.v2.NotebookService.CreateInstance`). |
| `protoPayload.request.instance.gceSetup.serviceAccounts` | GCP Service Account attached to the notebook VM—check immediately for `actAs` escalation into privileged SAs. |
| `protoPayload.request.instance.gceSetup.machineType`, `protoPayload.request.instance.gceSetup.acceleratorConfigs` | Machine shape (including GPU-embedded `a2-*`/`g2-*`) and attached GPU accelerators on N1 shapes (high-signal cryptojacking indicators). |
| `protoPayload.request.instance.gceSetup.metadata` | Captures `post-startup-script`, `proxy-mode`, and `enable-oslogin` overrides. |
| `operation.id`, `operation.first` | LRO correlation ID (`operation.producer: "notebooks.googleapis.com"`); follow to `operation.last: true` to confirm provisioning succeeded. |
| `protoPayload.authenticationInfo.principalEmail` | Caller provisioning the Workbench VM; verify against authorized data-science users. |
| `protoPayload.requestMetadata.callerIp` | Source IP issuing the creation request; correlate with `callerSuppliedUserAgent`. |

### What to Investigate

1. Confirm provisioning completed by correlating `operation.id` to `operation.last: true`, then inspect `gceSetup.serviceAccounts` (comparing against the caller's own permissions for [ActAs](/events/gcp-iam-serviceaccounts-actas/) escalation), `acceleratorConfigs` (expensive GPUs), `machineType`, and `gceSetup.metadata["post-startup-script"]`.
2. Check whether `notebooks.googleapis.com` was freshly enabled right beforehand via `ServiceUsage.EnableService` in a non-ML project, and check companion [Vertex AI Custom Jobs](/events/gcp-aiplatform-createcustomjob/) or [GCE VM launches](/events/gcp-compute-instances-insert/).
3. Pivot in Cloud Audit Logs on the attached Workbench service account immediately after `timestamp` to detect metadata-server token theft targeting Secret Manager, GCS, or IAM.
4. Delete unauthorized Workbench instances and enforce Organization Policies restricting GPU regions, allowed service accounts, and external IPs—using `constraints/compute.vmExternalIpAccess` or a Custom Organization Policy Constraint on `notebooks.googleapis.com/Instance` with CEL condition `resource.gceSetup.disablePublicIp == true`.

### Sample Event

**Synthetic scenario.** `draco@fantasticlogs.cloud` initiates creation (`operation.first: true`) of a GPU-equipped Vertex AI Workbench instance (`wb-gpu-v100-01`) on `n1-standard-8` with an attached `NVIDIA_TESLA_V100` accelerator, attached to privileged service account `ml-prod-admin@fantasticlogs-prod.iam.gserviceaccount.com` with an external `post-startup-script`. Completion (`operation.last: true`) is not shown in this start record. Exact `gceSetup` field serialization remains unverified against a live lab capture.

```json
{
  "protoPayload": {
    "@type": "type.googleapis.com/google.cloud.audit.AuditLog",
    "authenticationInfo": {
      "principalEmail": "draco@fantasticlogs.cloud"
    },
    "requestMetadata": {
      "callerIp": "203.0.113.66",
      "callerSuppliedUserAgent": "google-cloud-sdk gcloud/515.0.0 command/gcloud.workbench.instances.create python/3.12.7 Linux/6.8.0-1015-gcp",
      "requestAttributes": {
        "time": "2026-04-16T10:38:14.110000000Z",
        "auth": {}
      },
      "destinationAttributes": {}
    },
    "serviceName": "notebooks.googleapis.com",
    "methodName": "google.cloud.notebooks.v2.NotebookService.CreateInstance",
    "authorizationInfo": [
      {
        "resource": "projects/fantasticlogs-prod/locations/us-central1-a",
        "permission": "notebooks.instances.create",
        "granted": true
      },
      {
        "resource": "projects/-/serviceAccounts/ml-prod-admin@fantasticlogs-prod.iam.gserviceaccount.com",
        "permission": "iam.serviceAccounts.actAs",
        "granted": true
      }
    ],
    "resourceName": "projects/fantasticlogs-prod/locations/us-central1-a/instances/wb-gpu-v100-01",
    "request": {
      "@type": "type.googleapis.com/google.cloud.notebooks.v2.CreateInstanceRequest",
      "parent": "projects/fantasticlogs-prod/locations/us-central1-a",
      "instanceId": "wb-gpu-v100-01",
      "instance": {
        "gceSetup": {
          "machineType": "n1-standard-8",
          "acceleratorConfigs": [
            {
              "type": "NVIDIA_TESLA_V100",
              "coreCount": "1"
            }
          ],
          "serviceAccounts": [
            {
              "email": "ml-prod-admin@fantasticlogs-prod.iam.gserviceaccount.com"
            }
          ],
          "metadata": {
            "post-startup-script": "https://cdn.malfoy-stage.example/init.sh"
          }
        }
      }
    },
    "status": {}
  },
  "insertId": "evt030000000012",
  "resource": {
    "type": "audited_resource",
    "labels": {
      "project_id": "fantasticlogs-prod",
      "method": "google.cloud.notebooks.v2.NotebookService.CreateInstance",
      "service": "notebooks.googleapis.com"
    }
  },
  "timestamp": "2026-04-16T10:38:14.380000Z",
  "severity": "NOTICE",
  "logName": "projects/fantasticlogs-prod/logs/cloudaudit.googleapis.com%2Factivity",
  "operation": {
    "id": "projects/fantasticlogs-prod/locations/us-central1-a/operations/operation-1776335894380-synthetic-wb-0012",
    "producer": "notebooks.googleapis.com",
    "first": true
  },
  "receiveTimestamp": "2026-04-16T10:38:14.910000Z"
}
```

### Sources

- [Google Cloud Vertex AI Workbench API: instances.create](https://cloud.google.com/vertex-ai/docs/workbench/reference/rest/v2/projects.locations.instances/create)
- [Vertex AI Audit Logging](https://cloud.google.com/vertex-ai/docs/general/audit-logging)
- [MITRE ATT&CK T1578.002](https://attack.mitre.org/techniques/T1578/002/)
- [MITRE ATT&CK T1496.001](https://attack.mitre.org/techniques/T1496/001/)
- [MITRE ATT&CK T1548.005](https://attack.mitre.org/techniques/T1548/005/)
