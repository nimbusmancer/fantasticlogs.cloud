---
title: "ArtifactRegistry: Docker-PutManifest / UploadArtifact"
description: "Pushes a container image manifest or software package into a Google Cloud Artifact Registry repository, enabling container supply-chain persistence."
tactics:
  - persistence
techniques:
  - T1525
csp: GCP
service: GCP - Artifact Registry
tags: ["GCP", "Artifact Registry", "Containers", "Supply Chain"]
reviewNote: "Full audit reviewed: December 31, 2026 (Google Cloud Artifact Registry audit logging & Monitored Resource docs; MITRE ATT&CK v19.1). Sample is synthetic; Artifact Registry Data Access Docker-PutManifest methodName and resourceName formatting await lab capture."
---

### Event

Uploads or overwrites a Docker/OCI container image manifest (`protoPayload.methodName: Docker-PutManifest`) or software package inside a Google Cloud Artifact Registry repository (`artifactregistry.googleapis.com`). Note that `UploadArtifact` in this page's title is a conceptual label reflecting the checked IAM permission (`artifactregistry.repositories.uploadArtifacts`): Artifact Registry Data Access `DATA_WRITE` logs emit **format-specific `methodName` values** (such as `Docker-PutManifest`, `Maven-Artifact-Upload`, `Npm-*`, and `Python-*`) rather than a single universal `UploadArtifact` method. Because artifact pushes are `DATA_WRITE` operations, they are **not** captured in GCP Cloud Audit Logs unless `DATA_WRITE` audit logging is enabled on `artifactregistry.googleapis.com`.

### Security Context

Implanting a trojanized container image into a production Artifact Registry repository (`T1525`) completes 3-cloud container supply-chain coverage alongside AWS ECR `PutImage` and Azure ACR `importImage/action` / `Push`. Attackers who compromise a developer workstation or Cloud Build service account can overwrite mutable production tags (`:latest`, `:prod`) so that every subsequent GKE pod restart, Cloud Run revision, or Cloud Function build automatically pulls and executes the backdoored image inside production. Because CI/CD builders push images continuously, alert on pushes from interactive human users, external non-CI IPs, or overwrites of protected release tags.

### Log Source

Google Cloud Audit Logs (**Data Access `DATA_WRITE`**, disabled by default, `cloudaudit.googleapis.com%2Fdata_access`, `resource.type: "audited_resource"`) with `protoPayload.serviceName: artifactregistry.googleapis.com` (reading `_Default` Data Access logs requires `roles/logging.privateLogViewer`; note that separate Artifact Registry platform request logs under `artifactregistry.googleapis.com/requests` use `resource.type: "artifactregistry.googleapis.com/Repository"`). For cross-format detection across Docker, Maven, npm, and Python repositories, filter on `protoPayload.authorizationInfo[].permission == "artifactregistry.repositories.uploadArtifacts"` or monitor format-specific `methodName` values (`Docker-PutManifest`, `Maven-Artifact-Upload`, etc.) alongside `google.devtools.artifactregistry.v1.ArtifactRegistry.SetIamPolicy` for repository exposure.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `protoPayload.methodName`, `protoPayload.authorizationInfo[].permission` | Format-specific upload method (`Docker-PutManifest`, `Maven-Artifact-Upload`, etc.) and common checked permission (`artifactregistry.repositories.uploadArtifacts`). |
| `protoPayload.authenticationInfo.principalEmail` | Identity pushing the image; alert immediately on human users or non-CI service accounts pushing to production repos. |
| `protoPayload.resourceName` | Exact Artifact Registry project, region, repository, package, and tag/digest pushed. |
| `protoPayload.requestMetadata.callerIp` | Source IP uploading the image; compare against Cloud Build or authorized GitHub/GitLab CI runner ranges. |
| `protoPayload.requestMetadata.callerSuppliedUserAgent` | Distinguishes CI push tooling from ad-hoc `docker/` or `crane` CLI uploads. |
| `logName` | Data Access log stream (`cloudaudit.googleapis.com%2Fdata_access`); requires explicit `DATA_WRITE` enablement. |

### What to Investigate

1. Compare `principalEmail` and `callerIp` against your authorized CI/CD builder service accounts (for example, Cloud Build triggers) and confirm whether an existing production tag was overwritten.
2. Check for companion build/deployment activity: [CloudBuild.CreateBuild](/events/gcp-cloudbuild-createbuild/), [Cloud Run service creation](/events/gcp-run-services-create/), and [GKE pods/exec](/events/gcp-gke-pods-exec-create/).
3. Inspect the pushed image manifest/layers (`gcloud artifacts docker images describe`) and Artifact Analysis vulnerability/provenance attestations; enable **Binary Authorization** to reject unsigned images on GKE/Cloud Run.
4. Enable immutable image tags on production Artifact Registry repositories and restrict `roles/artifactregistry.writer` to CI/CD service accounts.

### Sample Event

**Synthetic scenario.** Human user `draco@fantasticlogs.cloud` pushes a container manifest directly to production tag `prod-api:latest` inside `projects/fantasticlogs-prod/locations/us-central1/repositories/prod-containers` from an external IP using Docker CLI. Exact `Docker-PutManifest` `resourceName` format remains unverified against a live lab capture.

```json
{
  "protoPayload": {
    "@type": "type.googleapis.com/google.cloud.audit.AuditLog",
    "authenticationInfo": {
      "principalEmail": "draco@fantasticlogs.cloud"
    },
    "requestMetadata": {
      "callerIp": "203.0.113.66",
      "callerSuppliedUserAgent": "docker/27.3.1 go/go1.22.7 git-commit/41ca978 kernel/6.8.0-1015-gcp os/linux arch/amd64",
      "requestAttributes": {
        "time": "2026-04-16T10:14:11.120000000Z",
        "auth": {}
      },
      "destinationAttributes": {}
    },
    "serviceName": "artifactregistry.googleapis.com",
    "methodName": "Docker-PutManifest",
    "authorizationInfo": [
      {
        "resource": "projects/fantasticlogs-prod/locations/us-central1/repositories/prod-containers",
        "permission": "artifactregistry.repositories.uploadArtifacts",
        "granted": true
      }
    ],
    "resourceName": "projects/fantasticlogs-prod/locations/us-central1/repositories/prod-containers/dockerImages/prod-api:latest",
    "status": {}
  },
  "insertId": "evt030000000005",
  "resource": {
    "type": "audited_resource",
    "labels": {
      "project_id": "fantasticlogs-prod",
      "service": "artifactregistry.googleapis.com",
      "method": "Docker-PutManifest"
    }
  },
  "timestamp": "2026-04-16T10:14:11.410000Z",
  "severity": "INFO",
  "logName": "projects/fantasticlogs-prod/logs/cloudaudit.googleapis.com%2Fdata_access",
  "receiveTimestamp": "2026-04-16T10:14:11.820000Z"
}
```

### Sources

- [Google Cloud Artifact Registry: Audit logging](https://cloud.google.com/artifact-registry/docs/audit-logging)
- [Google Cloud: Binary Authorization overview](https://cloud.google.com/binary-authorization/docs/overview)
- [MITRE ATT&CK T1525](https://attack.mitre.org/techniques/T1525/)
