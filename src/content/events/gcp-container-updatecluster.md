---
title: ClusterManager.UpdateCluster
description: "Updates GKE cluster-level security, network exposure, logging, or Binary Authorization settings."
tactics:
  - defense-impairment
techniques:
  - T1685.002
  - T1686.001
csp: GCP
service: GCP - GKE
tags: ["GCP", "GKE", "Kubernetes"]
reviewNote: "Full audit reviewed: December 31, 2026 (Google Cloud GKE v1 ClusterUpdate API & Audit Logging docs; MITRE ATT&CK v19.1). Sample is synthetic; exact ClusterManager.UpdateCluster request.update subfields await lab capture."
---

### Event

`google.container.v1.ClusterManager.UpdateCluster` modifies cluster-wide configuration on a Google Kubernetes Engine (GKE) cluster via `request.update` — including `desiredControlPlaneEndpointsConfig.ipEndpointsConfig` (control-plane public endpoint and `authorizedNetworksConfig` CIDR allowlists, which replace the deprecated `desiredMasterAuthorizedNetworksConfig` field), `desiredLoggingConfig` (enabling or disabling operational and diagnostic component logs such as `SYSTEM_COMPONENTS`, `WORKLOADS`, and `APISERVER` operational logs), `desiredBinaryAuthorization`, `desiredSecurityPostureConfig`, and `desiredNetworkPolicy`. Note that `desiredLoggingConfig` does **not** disable Kubernetes Admin Activity audit logs (`cloudaudit.googleapis.com%2Factivity`), which remain enabled in Google Cloud's `_Required` bucket.

### Security Context

Weakening GKE cluster controls via `UpdateCluster` can expose the Kubernetes API server to `0.0.0.0/0` (`T1686.001`), disable cluster operational/workload/API-server diagnostic logging (`desiredLoggingConfig.componentConfig.enableComponents` cleared — `T1685.002`), disable Binary Authorization to permit unsigned container images, or disable GKE Threat Detection. While Kubernetes Admin Activity audit logs remain always-on in `_Required` (tampering with their export requires modifying Cloud Logging sinks/exclusions), disabling `WORKLOADS`, `SYSTEM_COMPONENTS`, or `APISERVER` operational logs blinds container stdout/stderr and diagnostic telemetry. Platform engineering also calls `UpdateCluster` for upgrades and maintenance, so always inspect **which** `desired*` fields inside `request.update` changed.

### Log Source

Google Cloud Audit Logs (**Admin Activity**, `cloudaudit.googleapis.com%2Factivity`) with `protoPayload.serviceName: container.googleapis.com` and `protoPayload.methodName: google.container.v1.ClusterManager.UpdateCluster` (also monitor `SetLoggingService`, `SetMasterAuth`, and `UpdateNodePool`). Admin Activity logs are always enabled in `_Required`. Because cluster updates are long-running operations, correlate `operation.id` to `operation.last: true` (`DONE`).

### Key Fields

| Field | Investigation value |
| --- | --- |
| `protoPayload.authenticationInfo.principalEmail` | Identity modifying the GKE cluster configuration. |
| `protoPayload.resourceName`, `resource.labels.cluster_name` | Target GKE cluster path and cluster name. |
| `protoPayload.request.update.desiredControlPlaneEndpointsConfig`, `desiredMasterAuthorizedNetworksConfig` | Changes to control-plane public endpoint exposure (`ipEndpointsConfig.enabled` / `publicEndpoint`) and CIDR allowlists (`ipEndpointsConfig.authorizedNetworksConfig`, replacing deprecated `desiredMasterAuthorizedNetworksConfig`—monitor **both** fields for `0.0.0.0/0` or `enabled: false`). |
| `protoPayload.request.update.desiredLoggingConfig` | Changes to GKE operational/diagnostic component logs (watch for removed `APISERVER` operational logs, `SYSTEM_COMPONENTS`, or `WORKLOADS`; K8s Admin Activity audit logs stay in `_Required`). |
| `protoPayload.authorizationInfo`, `protoPayload.status` | Checked `container.clusters.update` permission and immediate API status. |
| `operation.id`, `operation.first`, `protoPayload.requestMetadata.callerIp`, `timestamp` | LRO correlation ID, source IP, and update time. |

### What to Investigate

1. Confirm completion (`operation.last: true`) and inspect every `desired*` property inside `protoPayload.request.update` against approved Terraform or cluster-management change tickets.
2. If `desiredControlPlaneEndpointsConfig.ipEndpointsConfig` (or legacy `desiredMasterAuthorizedNetworksConfig`) opened control-plane public access or added an unknown external IP/CIDR, immediately inspect Kubernetes API audit logs for [io.k8s.authorization.rbac.v1.clusterrolebindings.create](/events/gcp-gke-clusterrolebindings-create/) and [io.k8s.core.v1.pods.exec.create](/events/gcp-gke-pods-exec-create/) from that CIDR.
3. If `desiredLoggingConfig`, `desiredBinaryAuthorization`, or `desiredSecurityPostureConfig` was weakened, restore controls and check Cloud Logging tampering events ([logging.sinks.update](/events/gcp-logging-sinks-update/), [logging.projects.exclusions.create](/events/gcp-logging-projects-exclusions-create/)).
4. Review VPC firewall rules ([compute.firewalls.insert](/events/gcp-compute-firewalls-insert/), [compute.firewalls.patch](/events/gcp-compute-firewalls-patch/)) for concurrent network exposure changes.

### Sample Event

**Synthetic scenario.** `draco@fantasticlogs.cloud` calls `ClusterManager.UpdateCluster` on `niffler-gke-prod` to add `0.0.0.0/0` to `desiredControlPlaneEndpointsConfig.ipEndpointsConfig.authorizedNetworksConfig.cidrBlocks` (older clients may populate the deprecated `desiredMasterAuthorizedNetworksConfig` field instead; monitor both). Neither operation completion nor subsequent Kubernetes API requests from external IPs are shown in this `first: true` LRO record. Exact `request.update` subfields remain unverified against a live lab capture.

```json
{
  "protoPayload": {
    "@type": "type.googleapis.com/google.cloud.audit.AuditLog",
    "authenticationInfo": {
      "principalEmail": "draco@fantasticlogs.cloud"
    },
    "requestMetadata": {
      "callerIp": "203.0.113.66",
      "callerSuppliedUserAgent": "google-cloud-sdk gcloud/505.0.0 command/gcloud.container.clusters.update invocation-id/90000000000000000000020000000017 environment/None environment-version/None client-os/LINUX client-os-ver/(6,1,0) client-pltf-arch/x86_64 interactive/False from-script/False python/3.11.9 term/xterm-256color (Linux 6.1.0-25-cloud-amd64),gzip(gfe)",
      "requestAttributes": {
        "time": "2026-04-16T09:31:04.110000000Z",
        "auth": {}
      },
      "destinationAttributes": {}
    },
    "serviceName": "container.googleapis.com",
    "methodName": "google.container.v1.ClusterManager.UpdateCluster",
    "authorizationInfo": [
      {
        "resource": "projects/fantasticlogs-prod/locations/us-central1/clusters/niffler-gke-prod",
        "permission": "container.clusters.update",
        "granted": true,
        "resourceAttributes": {}
      }
    ],
    "resourceName": "projects/fantasticlogs-prod/locations/us-central1/clusters/niffler-gke-prod",
    "request": {
      "@type": "type.googleapis.com/google.container.v1.UpdateClusterRequest",
      "name": "projects/fantasticlogs-prod/locations/us-central1/clusters/niffler-gke-prod",
      "update": {
        "desiredControlPlaneEndpointsConfig": {
          "ipEndpointsConfig": {
            "enabled": true,
            "authorizedNetworksConfig": {
              "enabled": true,
              "cidrBlocks": [
                {
                  "displayName": "temporary-debug",
                  "cidrBlock": "0.0.0.0/0"
                }
              ]
            }
          }
        }
      }
    }
  },
  "insertId": "evt020000000017",
  "resource": {
    "type": "gke_cluster",
    "labels": {
      "project_id": "fantasticlogs-prod",
      "location": "us-central1",
      "cluster_name": "niffler-gke-prod"
    }
  },
  "timestamp": "2026-04-16T09:31:04.310000Z",
  "severity": "NOTICE",
  "logName": "projects/fantasticlogs-prod/logs/cloudaudit.googleapis.com%2Factivity",
  "operation": {
    "id": "operation-1776331864310-synthetic-gke-0017",
    "producer": "container.googleapis.com",
    "first": true
  },
  "receiveTimestamp": "2026-04-16T09:31:04.610000Z"
}
```

### Sources

- [GKE API: projects.locations.clusters.update](https://docs.cloud.google.com/kubernetes-engine/docs/reference/rest/v1/projects.locations.clusters/update)
- [GKE Audit Logging Overview](https://docs.cloud.google.com/kubernetes-engine/docs/how-to/audit-logging)
- [MITRE ATT&CK T1685.002](https://attack.mitre.org/techniques/T1685/002/)
- [MITRE ATT&CK T1686.001](https://attack.mitre.org/techniques/T1686/001/)
