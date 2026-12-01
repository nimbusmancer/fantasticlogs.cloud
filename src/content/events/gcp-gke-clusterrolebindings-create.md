---
title: io.k8s.authorization.rbac.v1.clusterrolebindings.create
description: "Creates a Kubernetes ClusterRoleBinding granting cluster-wide RBAC permissions inside a GKE cluster."
tactics:
  - persistence
  - privilege-escalation
techniques:
  - T1098.006
csp: GCP
service: GCP - GKE
tags: ["GCP", "GKE", "Kubernetes"]
reviewNote: "Full audit reviewed: November 30, 2026 (Google Cloud docs & MITRE ATT&CK v19.1 cross-cloud parity pass). Sample is synthetic; exact GKE RBAC request payload serialization awaits lab capture."
---

### Event

`io.k8s.authorization.rbac.v1.clusterrolebindings.create` is a GKE Kubernetes API Server Admin Activity audit log recording creation of a cluster-wide RBAC `ClusterRoleBinding`. Binding a `User`, `Group`, or `ServiceAccount` to `ClusterRole/cluster-admin` (or another broad `ClusterRole`) grants unrestricted Kubernetes API permissions across every namespace in the GKE cluster — including reading all Kubernetes Secrets, deploying privileged DaemonSets, and execing into any pod.

### Security Context

Creating a malicious `ClusterRoleBinding` (especially binding `cluster-admin` or `system:anonymous` / `system:authenticated`) establishes durable container-cluster persistence and privilege escalation (`T1098.006`, GCP parity with [AWS EKS Kubernetes Audit: clusterrolebindings (create)](/events/aws-eks-kube-audit-clusterrolebindings-create/), [Azure AKS Kubernetes Audit: clusterrolebindings (create)](/events/azure-aks-kube-audit-clusterrolebindings-create/), and AWS `eks:AssociateAccessPolicy`), surviving GCP IAM role removals if bound to an in-cluster Kubernetes `ServiceAccount` token or external OIDC subject. Legitimate GitOps controllers (ArgoCD, Flux, Helm) also create `ClusterRoleBinding` objects during chart installs.

### Log Source

Google Cloud Audit Logs for GKE (**Admin Activity**, `cloudaudit.googleapis.com%2Factivity`, `resource.type: k8s_cluster`) with `protoPayload.serviceName: k8s.io` and `protoPayload.methodName: io.k8s.authorization.rbac.v1.clusterrolebindings.create` (monitor `*.clusterrolebindings.update`, `*.clusterrolebindings.patch`, and namespace-scoped `*.rolebindings.create` too). GKE Admin Activity audit logs are enabled by default in `_Required`.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `protoPayload.authenticationInfo.principalEmail` | Authenticated GCP user or Kubernetes ServiceAccount creating the binding. |
| `protoPayload.resourceName` | Created `ClusterRoleBinding` resource path (`rbac.authorization.k8s.io/v1/clusterrolebindings/{name}`). |
| `protoPayload.request.roleRef.name` | Granted `ClusterRole` (high alert for `cluster-admin`, `admin`, `edit`, or custom wildcard roles). |
| `protoPayload.request.subjects` | Bound principals (`User`, `Group`, `ServiceAccount`, namespace) — watch for external accounts, `system:unauthenticated`, or workload ServiceAccounts. |
| `resource.labels.cluster_name`, `resource.labels.location` | Target GKE cluster name and region/zone. |
| `protoPayload.authorizationInfo`, `protoPayload.status` | Checked `clusterrolebindings.create` authorization and API outcome. |
| `protoPayload.requestMetadata.callerIp`, `protoPayload.requestMetadata.callerSuppliedUserAgent`, `timestamp` | Source IP, `kubectl`/Helm client string, and creation time. |

### What to Investigate

1. Confirm the outcome and inspect `protoPayload.request.roleRef.name` and `subjects[]`; any non-GitOps binding to `cluster-admin` in production warrants immediate containment.
2. Check whether `principalEmail` obtained GKE admin rights via a recent GCP IAM binding ([add-iam-policy-binding](/events/gcp-add-iam-policy-binding/) granting `roles/container.admin`) or control-plane change ([ClusterManager.UpdateCluster](/events/gcp-container-updatecluster/)).
3. Pivot on every subject listed in `protoPayload.request.subjects` in subsequent GKE audit logs for `secrets.get`/`list`, [io.k8s.core.v1.pods.exec.create](/events/gcp-gke-pods-exec-create/), or privileged pod/DaemonSet deployments.
4. Review cluster `ClusterRole` definitions if `roleRef.name` references a custom role rather than built-in `cluster-admin`.

### Sample Event

**Synthetic scenario.** `draco@fantasticlogs.cloud` creates `ClusterRoleBinding` `ops-debug-admin` granting `cluster-admin` to Kubernetes ServiceAccount `default` in namespace `prod` on GKE cluster `niffler-gke-prod`. Subsequent Secret reads or pod execs by that ServiceAccount are not shown in this record alone. Exact `protoPayload.request` Kubernetes object nesting remains unverified against a live lab capture.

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
        "time": "2026-04-16T09:24:11.110000000Z",
        "auth": {}
      },
      "destinationAttributes": {}
    },
    "serviceName": "k8s.io",
    "methodName": "io.k8s.authorization.rbac.v1.clusterrolebindings.create",
    "authorizationInfo": [
      {
        "resource": "rbac.authorization.k8s.io/v1/clusterrolebindings/ops-debug-admin",
        "permission": "io.k8s.authorization.rbac.v1.clusterrolebindings.create",
        "granted": true
      }
    ],
    "resourceName": "rbac.authorization.k8s.io/v1/clusterrolebindings/ops-debug-admin",
    "request": {
      "@type": "rbac.authorization.k8s.io/v1.ClusterRoleBinding",
      "metadata": {
        "name": "ops-debug-admin"
      },
      "roleRef": {
        "apiGroup": "rbac.authorization.k8s.io",
        "kind": "ClusterRole",
        "name": "cluster-admin"
      },
      "subjects": [
        {
          "kind": "ServiceAccount",
          "name": "default",
          "namespace": "prod"
        }
      ]
    },
    "status": {}
  },
  "insertId": "evt020000000016",
  "resource": {
    "type": "k8s_cluster",
    "labels": {
      "project_id": "fantasticlogs-prod",
      "location": "us-central1",
      "cluster_name": "niffler-gke-prod"
    }
  },
  "timestamp": "2026-04-16T09:24:11.310000Z",
  "severity": "NOTICE",
  "logName": "projects/fantasticlogs-prod/logs/cloudaudit.googleapis.com%2Factivity",
  "receiveTimestamp": "2026-04-16T09:24:11.610000Z"
}
```

### Sources

- [GKE Audit Logging Overview](https://docs.cloud.google.com/kubernetes-engine/docs/how-to/audit-logging)
- [GKE: Role-Based Access Control (RBAC)](https://docs.cloud.google.com/kubernetes-engine/docs/how-to/role-based-access-control)
- [MITRE ATT&CK T1098.006](https://attack.mitre.org/techniques/T1098/006/)
