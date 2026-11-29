---
title: "AKS Kubernetes Audit: pods/exec (create)"
description: "Records a Kubernetes API Server audit event for executing an interactive shell or command inside a running Azure Kubernetes Service (AKS) pod."
tactics:
  - execution
techniques:
  - T1609
csp: Azure
service: Azure - AKS
tags: ["Azure", "AKS", "Kubernetes"]
reviewNote: "Full audit reviewed: November 29, 2026 (Microsoft Learn docs & MITRE ATT&CK v19.1). Sample is synthetic; AKSAuditAdmin resource-specific JSON formatting and ResponseStarted vs. ResponseComplete staging await lab capture."
---

### Event

Records an API request to the `pods/exec` subresource (`Verb: "create"`, `ObjectRef.resource: "pods"`, `ObjectRef.subresource: "exec"`) on an Azure Kubernetes Service (AKS) cluster's Kubernetes API server—typically triggered by `kubectl exec` or an API client opening an interactive shell or running a one-off command inside a running container.

### Security Context

Container administration commands via `pods/exec` are the primary post-compromise execution vector inside Kubernetes (`T1609`). Once an adversary obtains cluster credentials—via `listClusterAdminCredential`, `listClusterUserCredential`, a compromised developer kubeconfig, or an exposed ServiceAccount token—`pods/exec` lets them run shells inside production pods to dump mounted secrets, harvest workload Managed Identity tokens (IMDS / Workload Identity OIDC tokens), pivot into the cluster VPC, or attempt container escapes. Because `pods/exec` upgrades the HTTP connection to SPDY/WebSocket (`ResponseStatus.code: 101`), the Kubernetes API audit log captures the initial command parameters in `RequestUri` (such as `command=/bin/sh`) but does **not** record keystrokes or command output inside the interactive shell. Engineers legitimately use `kubectl exec` for troubleshooting in dev/staging, but production `pods/exec`—especially into `kube-system` or privileged pods—should be tightly monitored or blocked.

### Log Source

AKS Kubernetes Audit Admin Logs (`Category: kube-audit-admin`), routed via AKS Diagnostic Settings in resource-specific mode to Log Analytics (`AKSAuditAdmin` table) or legacy `AzureDiagnostics` (`Category == "kube-audit-admin"` / `"kube-audit"`). **Not enabled by default:** diagnostic logging must be explicitly configured on each `Microsoft.ContainerService/managedClusters` resource. Prefer `kube-audit-admin` over full `kube-audit` to reduce read-only noise while preserving all state-changing and exec requests.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `Category` | Identifies AKS Kubernetes API audit stream (`kube-audit-admin` -> `AKSAuditAdmin` table). |
| `Verb` | Action performed (`create` for `pods/exec`, paired with `ObjectRef.resource: "pods"` and `ObjectRef.subresource: "exec"`). |
| `RequestUri` | Full API path and URL-encoded query parameters revealing target namespace, pod, container, and executed `command=` arguments. |
| `User` | Authenticated Kubernetes identity (`username`, `uid`, `groups`—for example, Entra ID UPN or `system:serviceaccount:...`). |
| `SourceIps` | Client source IP address(es) connecting to the AKS API server. |
| `ObjectRef` | Structured target metadata (`namespace`, `name`, `resource`, `subresource`, `apiVersion`). |
| `ResponseStatus` | HTTP upgrade status (`101` Switching Protocols for active exec stream; `403` for RBAC denial). |
| `_ResourceId` | Full ARM resource ID of the targeted AKS managed cluster. |

### What to Investigate

1. Decode `RequestUri` query parameters (`command=`, `container=`, `tty=`, `stdin=`) and check whether the targeted pod runs privileged, mounts sensitive ConfigMaps/Secrets, or carries an Azure Workload Identity / Managed Identity.
2. Verify how the caller obtained cluster access by checking ARM Activity Logs for preceding [AKS admin credential listings](/events/azure-microsoft-containerservice-managedclusters-listclusteradmincredential-action/), [AKS user credential listings](/events/azure-microsoft-containerservice-managedclusters-listclusterusercredential-action/), or [AKS Run Command](/events/azure-microsoft-containerservice-managedclusters-runcommand-action/).
3. Search `AKSAuditAdmin` for the same `User.username` and `SourceIps` for companion persistence or privilege escalation—such as [ClusterRoleBinding creation](/events/azure-aks-kube-audit-clusterrolebindings-create/), `pods/attach`, `pods/portforward`, `secrets` reads, or privileged pod deployments.
4. Correlate Defender for Containers runtime alerts, host/node audit logs, and [Managed Identity sign-ins](/events/azure-entra-signinlogs-managedidentity/) to determine what ran inside the interactive shell.

### Sample Event

**Synthetic scenario.** The sample records Draco Malfoy executing `/bin/sh` interactively inside the `checkout-api-6d9f4b8c7d-xk2p9` pod in the `prod-payments` namespace of `aks-occamy-prod` from an external IP address.

Exact field presence, `User` object key casing across Entra-integrated AKS clusters, and resource-specific `AKSAuditAdmin` column types remain unverified against captured logs. Names and illustrative identifiers do not prove intent or downstream activity.

```json
{
  "TimeGenerated": "2026-04-15T19:02:44.5182904Z",
  "Category": "kube-audit-admin",
  "AuditId": "90000000-0000-4000-8000-000200000211",
  "Stage": "ResponseStarted",
  "Verb": "create",
  "RequestUri": "/api/v1/namespaces/prod-payments/pods/checkout-api-6d9f4b8c7d-xk2p9/exec?command=%2Fbin%2Fsh&container=checkout-api&stdin=true&stdout=true&tty=true",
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
    "resource": "pods",
    "subresource": "exec",
    "namespace": "prod-payments",
    "name": "checkout-api-6d9f4b8c7d-xk2p9",
    "apiVersion": "v1"
  },
  "ResponseStatus": {
    "code": 101
  },
  "Annotations": {
    "authorization.k8s.io/decision": "allow",
    "authorization.k8s.io/reason": "RBAC: allowed by ClusterRoleBinding \"cluster-admin-binding\""
  },
  "_ResourceId": "/subscriptions/20000000-0000-4000-8000-000000000001/resourcegroups/rg-occamy-pipeline/providers/microsoft.containerservice/managedclusters/aks-occamy-prod",
  "TenantId": "70000000-0000-4000-8000-000000000001"
}
```

### Sources

- [Azure Kubernetes Service: Control plane resource logs (kube-audit-admin)](https://learn.microsoft.com/en-us/azure/aks/monitor-aks#control-plane-logs)
- [Azure Monitor Logs table reference: AKSAuditAdmin](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/aksauditadmin)
- [Kubernetes Auditing documentation](https://kubernetes.io/docs/tasks/debug/debug-cluster/audit/)
- [MITRE ATT&CK T1609](https://attack.mitre.org/techniques/T1609/)
