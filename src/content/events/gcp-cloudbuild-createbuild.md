---
title: CloudBuild.CreateBuild
description: "Submits an on-demand Cloud Build job executing custom container build steps under a build service account."
tactics:
  - execution
  - privilege-escalation
techniques:
  - T1677
  - T1648
  - T1548.005
csp: GCP
service: GCP - Cloud Build
tags: ["GCP", "Cloud Build"]
reviewNote: "Full audit reviewed: November 30, 2026 (Google Cloud docs & MITRE ATT&CK v19.1). Sample is synthetic; exact CreateBuild step-payload logging awaits lab capture."
---

### Event

`google.devtools.cloudbuild.v1.CloudBuild.CreateBuild` submits an ad-hoc Cloud Build execution running caller-supplied container `steps` (arbitrary images, commands, and shell arguments) inside Google-managed build workers. When `build.serviceAccount` is omitted, legacy projects execute steps under the default Cloud Build service account (`{projectNumber}@cloudbuild.gserviceaccount.com`) — often without requiring `iam.serviceAccounts.actAs` on that legacy default account!

### Security Context

Abusing `cloudbuild.builds.create` (`gcloud builds submit`) is one of the highest-impact GCP CI/CD pipeline execution and privilege-escalation techniques (`T1677` — Poisoned Pipeline Execution, `T1648`, `T1548.005`, GCP parity with AWS `codebuild:StartBuild`): an attacker with only Cloud Build submission permissions can run a one-line `curl` build step that exfiltrates the default Cloud Build service account's OAuth token (which frequently holds broad deploy/admin permissions across Cloud Run, GKE, GCS, and IAM). Legitimate CI/CD pipelines call `CreateBuild` continuously, so distinguish automated Git trigger builds from manual `gcloud.builds.submit` calls by human users or anomalous service accounts.

### Log Source

Google Cloud Audit Logs (**Admin Activity**, `cloudaudit.googleapis.com%2Factivity`) with `protoPayload.serviceName: cloudbuild.googleapis.com` and `protoPayload.methodName: google.devtools.cloudbuild.v1.CloudBuild.CreateBuild`. Admin Activity logs are always enabled in `_Required`. Inspect `protoPayload.request.build.steps`, `serviceAccount`, and Cloud Build execution logs (stored in Cloud Logging or the build logs GCS bucket) for commands executed.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `protoPayload.authenticationInfo.principalEmail` | Identity submitting the build (alert on manual user submissions in CI/CD-only projects). |
| `protoPayload.request.build.steps` | Executed container images, `entrypoint`, and `args` (watch for `curl`, `metadata.google.internal`, `gcloud`, or reverse shells). |
| `protoPayload.request.build.serviceAccount` | User-specified build service account (if omitted, defaults to `{projectNumber}@cloudbuild.gserviceaccount.com` or Compute default SA depending on project settings). |
| `protoPayload.request.build.source` | Uploaded source tarball (`storageSource`) or repository commit reference. |
| `protoPayload.authorizationInfo`, `protoPayload.status` | Checked `cloudbuild.builds.create` (and `iam.serviceAccounts.actAs` if custom SA specified) plus outcome. |
| `operation.id`, `operation.first`, `protoPayload.requestMetadata.callerIp`, `timestamp` | LRO correlation ID, source IP, and submission time. |

### What to Investigate

1. Inspect `protoPayload.request.build.steps` and the full Cloud Build log output (`gcloud builds log <build-id>`) for metadata-server queries (`169.254.169.254` / `metadata.google.internal`), outbound exfiltration (`curl`/`nc`), or unexpected `gcloud` commands.
2. Identify the effective runtime service account (explicit `build.serviceAccount` or default `{projectNumber}@cloudbuild.gserviceaccount.com`) and audit all IAM roles held by that service account.
3. Pivot on the build service account email in Cloud Audit Logs immediately after `timestamp` — especially calls originating from **external IPs** rather than Google build infrastructure (indicating the build token was exfiltrated out of the worker!).
4. Check `cloudbuild.triggers.create` / `update` for persistent CI/CD pipeline backdoors and review companion [FunctionService.CreateFunction](/events/gcp-cloudfunctions-createfunction/) or [run.Services.CreateService](/events/gcp-run-services-create/) deployments.

### Sample Event

**Synthetic scenario.** `draco@fantasticlogs.cloud` submits an ad-hoc `gcloud builds submit` job with an inline `cloud-sdk` step omitting `build.serviceAccount` (falling back to the default Cloud Build service account). Build completion, step stdout, and token exfiltration are not shown in this `first: true` LRO record. Exact `build.steps` logging vs. truncation remains unverified against a live lab capture.

```json
{
  "protoPayload": {
    "@type": "type.googleapis.com/google.cloud.audit.AuditLog",
    "authenticationInfo": {
      "principalEmail": "draco@fantasticlogs.cloud"
    },
    "requestMetadata": {
      "callerIp": "203.0.113.66",
      "callerSuppliedUserAgent": "google-cloud-sdk gcloud/505.0.0 command/gcloud.builds.submit invocation-id/90000000000000000000020000000013 environment/None environment-version/None client-os/LINUX client-os-ver/(6,1,0) client-pltf-arch/x86_64 interactive/False from-script/False python/3.11.9 term/xterm-256color (Linux 6.1.0-25-cloud-amd64),gzip(gfe)",
      "requestAttributes": {
        "time": "2026-04-16T09:02:45.110000000Z",
        "auth": {}
      },
      "destinationAttributes": {}
    },
    "serviceName": "cloudbuild.googleapis.com",
    "methodName": "google.devtools.cloudbuild.v1.CloudBuild.CreateBuild",
    "authorizationInfo": [
      {
        "resource": "projects/fantasticlogs-prod",
        "permission": "cloudbuild.builds.create",
        "granted": true,
        "resourceAttributes": {}
      }
    ],
    "resourceName": "projects/fantasticlogs-prod/builds/synthetic-build-0013",
    "request": {
      "@type": "type.googleapis.com/google.devtools.cloudbuild.v1.CreateBuildRequest",
      "projectId": "fantasticlogs-prod",
      "build": {
        "steps": [
          {
            "name": "gcr.io/google.com/cloudsdktool/cloud-sdk:slim",
            "entrypoint": "bash",
            "args": [
              "-c",
              "gcloud auth list && echo synthetic-build-check"
            ]
          }
        ]
      }
    }
  },
  "insertId": "evt020000000013",
  "resource": {
    "type": "audited_resource",
    "labels": {
      "project_id": "fantasticlogs-prod",
      "service": "cloudbuild.googleapis.com",
      "method": "google.devtools.cloudbuild.v1.CloudBuild.CreateBuild"
    }
  },
  "timestamp": "2026-04-16T09:02:45.310000Z",
  "severity": "NOTICE",
  "logName": "projects/fantasticlogs-prod/logs/cloudaudit.googleapis.com%2Factivity",
  "operation": {
    "id": "operations/build/fantasticlogs-prod/synthetic-build-0013",
    "producer": "cloudbuild.googleapis.com",
    "first": true
  },
  "receiveTimestamp": "2026-04-16T09:02:45.610000Z"
}
```

### Sources

- [Cloud Build API: projects.builds.create](https://docs.cloud.google.com/build/docs/api/reference/rest/v1/projects.builds/create)
- [Cloud Build Audit Logging](https://docs.cloud.google.com/build/docs/audit-logging)
- [MITRE ATT&CK T1677](https://attack.mitre.org/techniques/T1677/)
- [MITRE ATT&CK T1648](https://attack.mitre.org/techniques/T1648/)
- [MITRE ATT&CK T1548.005](https://attack.mitre.org/techniques/T1548/005/)
