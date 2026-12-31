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
reviewNote: "Full audit reviewed: December 31, 2026 (Google Cloud GKE Audit Logging docs; MITRE ATT&CK v19.1). Sample is synthetic; exact GKE pods/exec labels and SPDY create vs. WebSocket get fields await lab capture."
---

### Event

`io.k8s.core.v1.pods.exec.create` (legacy SPDY `POST`) and `io.k8s.core.v1.pods.exec.get` (Kubernetes 1.30/1.31+ WebSocket `GET`) are GKE Kubernetes API Server audit events recording an interactive shell or command invocation inside a running container (`kubectl exec`). GKE Cloud Audit Logs capture the caller, source IP, target namespace, and pod `exec` subresource in `protoPayload.resourceName`, **and GKE automatically populates the top-level log label `labels."command.gke.io/command"` with the explicit command arguments passed to `kubectl exec`** (while interactive keystrokes and stdout/stderr typed inside an opened shell are **never** recorded).

### Security Context

Running `kubectl exec` against production GKE pods gives an attacker immediate code execution inside the container (`T1609`, GCP parity with AWS EKS `pods/exec`, AWS ECS `ExecuteCommand`, and Azure AKS `pods/exec`), exposing mounted Kubernetes Secrets, Workload Identity Google Cloud OAuth tokens, and potential container-escape paths on privileged or `hostPath` pods. Developers sometimes exec into staging pods for debugging, but `pods/exec` in production namespaces (`kube-system`, `payments`, `prod`) is a high-priority detection signal.

### Log Source

Google Cloud Audit Logs for GKE (`resource.type: k8s_cluster`, `protoPayload.serviceName: k8s.io`). **Critical Admin Activity vs. Data Access split (Kubernetes 1.30+ blind spot):**
- **SPDY `POST` (`io.k8s.core.v1.pods.exec.create`):** emitted to always-on **Admin Activity** (`cloudaudit.googleapis.com%2Factivity`, `severity: NOTICE`).
- **Kubernetes 1.30/1.31+ WebSocket `GET` (`io.k8s.core.v1.pods.exec.get`):** emitted to **Data Access** (`cloudaudit.googleapis.com%2Fdata_access`, `severity: INFO`), which is **off by default** unless Data Access (`DATA_READ`) audit logging is explicitly enabled on **`container.googleapis.com`** (*Kubernetes Engine API*) or **`allServices`** (`k8s.io` is the emitted `serviceName`, not a configurable IAM `auditConfigs` service name; viewing `_Default` Data Access logs also requires `roles/logging.privateLogViewer`).

Build SIEM rules across both streams with regex `protoPayload.methodName=~"io.k8s.core.v1.pods.exec.(create|get)"` (and also watch `pods.attach.(create|get)` and `pods.portforward.(create|get)`).

### Key Fields

| Field | Investigation value |
| --- | --- |
| `protoPayload.methodName` | Exec protocol method: `io.k8s.core.v1.pods.exec.create` (SPDY, Admin Activity) or `io.k8s.core.v1.pods.exec.get` (K8s 1.30+ WebSocket, opt-in Data Access). |
| `protoPayload.authenticationInfo.principalEmail` | Authenticated GCP user, Google Group, or Kubernetes service account executing inside the pod. |
| `protoPayload.resourceName` | Target namespace, pod name, and `exec` subresource (`core/v1/namespaces/{ns}/pods/{pod}/exec`). |
| `labels."command.gke.io/command"` | Top-level GKE audit log label automatically populated with the explicit command arguments passed to `kubectl exec` (e.g., `/bin/sh` or `cat /var/run/secrets/...`); interactive shell keystrokes and stdout/stderr are not logged. |
| `resource.labels.cluster_name`, `resource.labels.location` | GKE cluster name and region/zone. |
| `protoPayload.authorizationInfo`, `protoPayload.status` | Checked `io.k8s.core.v1.pods.exec.create` (or `.get`) authorization (`granted: true`) and API status. |
| `protoPayload.requestMetadata.callerIp`, `protoPayload.requestMetadata.callerSuppliedUserAgent` | Source IP and client (`kubectl/v1.29.x` SPDY vs. `kubectl/v1.31.x` WebSocket, SDK, or Cloud Shell). |
| `timestamp`, `logName`, `insertId` | Session start time, audit stream (`%2Factivity` vs. `%2Fdata_access`), and deduplication ID. |

### What to Investigate

1. Confirm `authorizationInfo[].granted: true`, inspect `labels."command.gke.io/command"` for the invoked command arguments, verify whether `principalEmail` is authorized to exec into that production namespace and pod, and ensure Data Access (`DATA_READ`) logging is enabled on `container.googleapis.com` (or `allServices`) so Kubernetes 1.30+ WebSocket `pods.exec.get` calls are not missed.
2. Inspect the targeted pod's security posture: bound Kubernetes ServiceAccount, GKE Workload Identity Google service account, mounted Secret volumes, and whether `privileged: true` or `hostPath` mounts exist.
3. Check for preceding GKE RBAC escalation ([io.k8s.authorization.rbac.v1.clusterrolebindings.create](/events/gcp-gke-clusterrolebindings-create/)) or control-plane exposure ([ClusterManager.UpdateCluster](/events/gcp-container-updatecluster/)).
4. Pivot on the pod's Workload Identity GCP service account in Cloud Audit Logs and check container runtime / EDR telemetry (GKE Threat Detection / Falco / Tetragon) for interactive commands typed inside an opened shell (while `labels."command.gke.io/command"` records the initial `kubectl exec` command arguments, subsequent interactive keystrokes and stdout/stderr are not recorded in audit logs).

### Sample Event

**Synthetic scenario.** `draco@fantasticlogs.cloud` runs `kubectl exec` (`/bin/sh`, captured in `labels."command.gke.io/command"`) via SPDY (`kubectl/v1.29.4`, `io.k8s.core.v1.pods.exec.create` in always-on **Admin Activity** `%2Factivity`, `severity: NOTICE`) against pod `payments-api-7c9f4b8d6-x9k2p` in the `prod` namespace of GKE cluster `niffler-gke-prod`. Modern `kubectl` 1.30/1.31+ clients using WebSocket instead emit `io.k8s.core.v1.pods.exec.get` in opt-in **Data Access** (`%2Fdata_access`, `severity: INFO`, enabled via `container.googleapis.com`). Because GKE audit logs do not record interactive shell transcripts after `/bin/sh` launches, inspect runtime telemetry and Workload Identity API logs.

```json
{
  "protoPayload": {
    "@type": "type.googleapis.com/google.cloud.audit.AuditLog",
    "authenticationInfo": {
      "principalEmail": "draco@fantasticlogs.cloud"
    },
    "requestMetadata": {
      "callerIp": "203.0.113.66",
      "callerSuppliedUserAgent": "kubectl/v1.29.4 (linux/amd64) kubernetes/5867d20",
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
  "severity": "NOTICE",
  "labels": {
    "command.gke.io/command": "/bin/sh"
  },
  "logName": "projects/fantasticlogs-prod/logs/cloudaudit.googleapis.com%2Factivity",
  "receiveTimestamp": "2026-04-16T09:18:22.610000Z"
}
```

### Sources

- [GKE Audit Logging Overview](https://docs.cloud.google.com/kubernetes-engine/docs/how-to/audit-logging)
- [GKE Security: Control Access and Audit Kubernetes APIs](https://docs.cloud.google.com/kubernetes-engine/docs/concepts/security-overview)
- [MITRE ATT&CK T1609](https://attack.mitre.org/techniques/T1609/)
