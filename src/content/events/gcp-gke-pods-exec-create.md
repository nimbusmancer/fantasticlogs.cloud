---
title: io.k8s.core.v1.pods.exec.create
description: "Executes an interactive shell or command inside a running GKE container via kubectl exec."
tactics:
  - execution
techniques:
  - T1609
csp: GCP
service: GCP - GKE
tags: ["GCP", "GKE", "Kubernetes"]
reviewNote: "Full audit reviewed: November 28, 2026 (Google Cloud docs & MITRE ATT&CK v19.1). Sample is synthetic; exact GKE pods/exec query-string requestMetadata and log stream await lab capture."
---

### Event

`io.k8s.core.v1.pods.exec.create` (and `io.k8s.core.v1.pods.exec.get` depending on Kubernetes/SPDY vs. WebSocket upgrade) is a GKE Kubernetes API Server audit log recording an interactive shell or command invocation inside a running container (`kubectl exec`). The Kubernetes API server logs the target namespace, pod name, container, and command invocation parameters, but **never** captures interactive keystrokes or stdout/stderr typed inside the shell.

### Security Context

Running `kubectl exec` against production GKE pods gives an attacker immediate code execution inside the container (`T1609`, GCP parity with AWS `ecs:ExecuteCommand`), exposing mounted Kubernetes Secrets, Workload Identity Google Cloud OAuth tokens, and potential container-escape paths on privileged or hostPath pods. Developers sometimes exec into staging pods for debugging, but `pods/exec` in production namespaces (`kube-system`, `payments`, `prod`) is a high-priority detection signal.

### Log Source

Google Cloud Audit Logs for GKE (**Kubernetes API Audit Logs — Data Access**, `cloudaudit.googleapis.com%2Fdata_access`, `resource.type: k8s_cluster`) with `protoPayload.serviceName: k8s.io` and `protoPayload.methodName: io.k8s.core.v1.pods.exec.create` (monitor `io.k8s.core.v1.pods.exec.*` regex to catch both `create` and `get`, plus `pods.attach.*` and `pods.portforward.*`). GKE emits Data Access audit logs for `pods/exec` when GKE API Server audit logging is enabled (default on modern Standard/Autopilot clusters); analysts need `roles/logging.privateLogViewer` to inspect Data Access logs in `_Default`.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `protoPayload.authenticationInfo.principalEmail` | Authenticated GCP user, Google Group, or Kubernetes service account executing inside the pod. |
| `protoPayload.resourceName` | Target namespace, pod name, and `exec` subresource (`core/v1/namespaces/{ns}/pods/{pod}/exec`). |
| `resource.labels.cluster_name`, `resource.labels.location` | GKE cluster name and region/zone. |
| `protoPayload.authorizationInfo`, `protoPayload.status` | Checked `io.k8s.core.v1.pods.exec.create` authorization (`granted: true`) and API status. |
| `protoPayload.requestMetadata.callerIp`, `protoPayload.requestMetadata.callerSuppliedUserAgent` | Source IP and client (`kubectl/v1.31.x`, SDK, or Cloud Shell). |
| `timestamp`, `logName`, `insertId` | Session start time, Data Access stream, and deduplication ID. |

### What to Investigate

1. Confirm `authorizationInfo[].granted: true` and verify whether `principalEmail` is authorized to exec into that production namespace and pod.
2. Inspect the targeted pod's security posture: bound Kubernetes ServiceAccount, GKE Workload Identity Google service account, mounted Secret volumes, and whether `privileged: true` or `hostPath` mounts exist.
3. Check for preceding GKE RBAC escalation ([io.k8s.authorization.rbac.v1.clusterrolebindings.create](/events/gcp-gke-clusterrolebindings-create/)) or control-plane exposure ([ClusterManager.UpdateCluster](/events/gcp-container-updatecluster/)).
4. Pivot on the pod's Workload Identity GCP service account in Cloud Audit Logs and check container runtime / EDR telemetry (GKE Threat Detection / Falco / Tetragon) for commands executed inside the shell.

### Sample Event

**Synthetic scenario.** `draco@fantasticlogs.cloud` runs `kubectl exec` against pod `payments-api-7c9f4b8d6-x9k2p` in the `prod` namespace of GKE cluster `niffler-gke-prod`. Because Kubernetes API audit logs do not record interactive shell transcripts, commands run inside the pod must be investigated via runtime telemetry and Workload Identity API logs. Exact `pods/exec` `request` / query-parameter fields remain unverified against a live lab capture.

```json
{
  "protoPayload": {
    "@type": "type.googleapis.com/google.cloud.audit.AuditLog",
    "authenticationInfo": {
      "principalEmail": "draco@fantasticlogs.cloud"
    },
    "requestMetadata": {
      "callerIp": "203.0.113.66",
      "callerSuppliedUserAgent": "kubectl/v1.31.2 (linux/amd64) kubernetes/5867d20",
      "requestAttributes": {
        "time": "2026-04-16T09:18:22.110000000Z",
        "auth": {}
      },
      "destinationAttributes": {}
    },
    "serviceName": "k8s.io",
    "methodName": "io.k8s.core.v1.pods.exec.create",
    "authorizationInfo": [
      {
        "resource": "core/v1/namespaces/prod/pods/payments-api-7c9f4b8d6-x9k2p/exec",
        "permission": "io.k8s.core.v1.pods.exec.create",
        "granted": true
      }
    ],
    "resourceName": "core/v1/namespaces/prod/pods/payments-api-7c9f4b8d6-x9k2p/exec",
    "status": {}
  },
  "insertId": "evt020000000015",
  "resource": {
    "type": "k8s_cluster",
    "labels": {
      "project_id": "fantasticlogs-prod",
      "location": "us-central1",
      "cluster_name": "niffler-gke-prod"
    }
  },
  "timestamp": "2026-04-16T09:18:22.310000Z",
  "severity": "INFO",
  "logName": "projects/fantasticlogs-prod/logs/cloudaudit.googleapis.com%2Fdata_access",
  "receiveTimestamp": "2026-04-16T09:18:22.610000Z"
}
```

### Sources

- [GKE Audit Logging Overview](https://docs.cloud.google.com/kubernetes-engine/docs/how-to/audit-logging)
- [GKE Security: Control Access and Audit Kubernetes APIs](https://docs.cloud.google.com/kubernetes-engine/docs/concepts/security-overview)
- [MITRE ATT&CK T1609](https://attack.mitre.org/techniques/T1609/)
