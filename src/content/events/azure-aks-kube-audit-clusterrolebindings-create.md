---
title: "AKS Kubernetes Audit: clusterrolebindings (create)"
description: "Records a Kubernetes API Server audit event creating a ClusterRoleBinding in Azure Kubernetes Service (AKS), granting cluster-wide RBAC permissions."
tactics:
  - persistence
  - privilege-escalation
techniques:
  - T1098.006
csp: Azure
service: Azure - AKS
tags: ["Azure", "AKS", "Kubernetes", "RBAC"]
reviewNote: "Full audit reviewed: December 31, 2026 (Microsoft Learn docs & MITRE ATT&CK v19.1). Sample is synthetic; AKSAuditAdmin RequestObject serialization for clusterrolebindings create awaits lab capture."
---

### Event

Records creation of a Kubernetes `ClusterRoleBinding` (`rbac.authorization.k8s.io/v1`) on an Azure Kubernetes Service (AKS) cluster (`Verb: "create"`, `ObjectRef.resource: "clusterrolebindings"`). A `ClusterRoleBinding` assigns a `ClusterRole` (such as `cluster-admin`) across **all namespaces** to one or more users, Entra ID groups, or Kubernetes `ServiceAccount` subjects.

### Security Context

Creating a backdoor `ClusterRoleBinding`—especially binding `cluster-admin` to a compromised pod's `ServiceAccount`, `system:authenticated`, `system:anonymous`, or an attacker's Entra ID user—establishes durable cluster-wide privilege escalation and persistence inside AKS (`T1098.006`). Because Kubernetes RBAC lives inside the cluster control plane rather than Azure ARM, an attacker who briefly obtains `listClusterAdminCredential` can plant a `ClusterRoleBinding` that survives subsequent Azure RBAC cleanup on the subscription. Helm chart installs, GitOps controllers (ArgoCD/Flux), and operator deployments also create `ClusterRoleBinding` objects legitimately; focus on `roleRef.name == "cluster-admin"`, interactive `kubectl` callers, and unexpected `subjects`.

### Log Source

AKS Kubernetes Audit Admin Logs (Diagnostic Settings category `kube-audit-admin`), collected via AKS Diagnostic Settings into Log Analytics. **Schema distinction:** in **resource-specific mode**, logs write top-level columns directly to the `AKSAuditAdmin` table (which has **no `Category` column** — use `Type: "AKSAuditAdmin"`), whereas legacy **`AzureDiagnostics`** filters on `Category == "kube-audit-admin"` and wraps the camelCase Kubernetes audit JSON inside `parse_json(log_s)`. Must be explicitly enabled on the AKS cluster; monitor companion `update` and `patch` verbs on `clusterrolebindings` and `clusterroles` as well.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `_ResourceId` | Full ARM resource ID of the targeted AKS cluster (resource-specific `AKSAuditAdmin` has no `Category` column; `Category == "kube-audit-admin"` applies only to legacy `AzureDiagnostics`). |
| `Verb` | Operation (`create`, `update`, or `patch`) paired with `ObjectRef.resource: "clusterrolebindings"`. |
| `User` | Authenticated caller creating the binding (`username`, `groups`); verify against GitOps/CI controllers vs. interactive users. |
| `SourceIps` | Source IP connecting to the AKS API server; correlate with `UserAgent`. |
| `ObjectRef` | Identifies `apiGroup: "rbac.authorization.k8s.io"`, `resource: "clusterrolebindings"`, and binding `name`. |
| `RequestObject` | Captures `roleRef.name` (alert immediately on `cluster-admin`) and `subjects` (target `ServiceAccount`, `User`, or `Group`) when logged at Request/RequestResponse audit level. |
| `ResponseStatus` | HTTP outcome (`201` Created vs. `403` Forbidden). |

### What to Investigate

1. Inspect `RequestObject.roleRef` and `RequestObject.subjects` (or query the live binding with `kubectl get clusterrolebinding <name> -o yaml`) to confirm whether `cluster-admin` or wildcard `ClusterRole` permissions were granted to an unexpected user or `ServiceAccount`.
2. Trace how the initiating actor gained cluster-admin privileges by checking ARM logs for [AKS admin credential listings](/events/azure-microsoft-containerservice-managedclusters-listclusteradmincredential-action/), [AKS user credential listings](/events/azure-microsoft-containerservice-managedclusters-listclusterusercredential-action/), or [AKS Run Command](/events/azure-microsoft-containerservice-managedclusters-runcommand-action/).
3. Pivot on the newly granted subject across `AKSAuditAdmin` for immediate follow-on [pod exec sessions](/events/azure-aks-kube-audit-pods-exec/), `secrets` enumeration, or DaemonSet/privileged pod deployments.
4. Delete unauthorized `ClusterRoleBinding` objects and rotate AKS local cluster-admin certificates (or disable local accounts in favor of Entra ID RBAC).

### Sample Event

**Synthetic scenario.** The sample shows a resource-specific `AKSAuditAdmin` record (top-level columns, no `Category` column; legacy `AzureDiagnostics` stores camelCase audit JSON in `log_s`) where Draco Malfoy creates `draco-cluster-admin-binding` granting `cluster-admin` to a `ServiceAccount` (`default`) in the `prod-payments` namespace.

Exact field presence, `RequestObject` inclusion under AKS's default audit policy level, and `AKSAuditAdmin` column types remain unverified against captured logs. Names and illustrative identifiers do not prove intent or downstream activity.

```json
{
  "TimeGenerated": "2026-04-15T19:03:18.9024118Z",
  "Type": "AKSAuditAdmin",
  "AuditId": "90000000-0000-4000-8000-000200000221",
  "Stage": "ResponseComplete",
  "Verb": "create",
  "RequestUri": "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings",
  "User": {
    "username": "draco@fantasticlogs.cloud",
    "uid": "30000000-0000-4000-8000-001010011010",
    "groups": [
      "system:authenticated"
    ]
  },
  "SourceIps": [
    "203.0.113.66"
  ],
  "UserAgent": "kubectl/v1.31.2 (linux/amd64) kubernetes/582467c",
  "ObjectRef": {
    "resource": "clusterrolebindings",
    "name": "draco-cluster-admin-binding",
    "apiGroup": "rbac.authorization.k8s.io",
    "apiVersion": "v1"
  },
  "RequestObject": {
    "kind": "ClusterRoleBinding",
    "apiVersion": "rbac.authorization.k8s.io/v1",
    "metadata": {
      "name": "draco-cluster-admin-binding"
    },
    "subjects": [
      {
        "kind": "ServiceAccount",
        "name": "default",
        "namespace": "prod-payments"
      }
    ],
    "roleRef": {
      "apiGroup": "rbac.authorization.k8s.io",
      "kind": "ClusterRole",
      "name": "cluster-admin"
    }
  },
  "ResponseStatus": {
    "code": 201
  },
  "_ResourceId": "/subscriptions/20000000-0000-4000-8000-000000000001/resourcegroups/rg-occamy-pipeline/providers/microsoft.containerservice/managedclusters/aks-occamy-prod",
  "TenantId": "70000000-0000-4000-8000-000000000001"
}
```

### Sources

- [Azure Kubernetes Service: Control plane resource logs (kube-audit-admin)](https://learn.microsoft.com/en-us/azure/aks/monitor-aks#control-plane-logs)
- [Azure Monitor Logs table reference: AKSAuditAdmin](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/aksauditadmin)
- [Kubernetes RBAC Authorization](https://kubernetes.io/docs/reference/access-authn-authz/rbac/)
- [MITRE ATT&CK T1098.006](https://attack.mitre.org/techniques/T1098/006/)
