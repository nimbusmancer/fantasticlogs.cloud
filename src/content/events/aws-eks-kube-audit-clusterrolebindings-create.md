---
title: "EKS Kubernetes Audit: clusterrolebindings (create)"
description: "Records a Kubernetes API Server audit event in Amazon EKS CloudWatch Logs creating a ClusterRoleBinding for cluster-wide RBAC persistence."
tactics:
  - persistence
  - privilege-escalation
techniques:
  - T1098.006
csp: AWS
service: AWS - EKS
tags: ["AWS", "EKS", "Kubernetes", "RBAC"]
reviewNote: "Full audit reviewed: November 29, 2026 (AWS docs & MITRE ATT&CK v19.1). Sample is synthetic; EKS CloudWatch audit level RequestObject inclusion for clusterrolebindings create awaits lab capture."
---

### Event

Records creation of a Kubernetes `ClusterRoleBinding` (`rbac.authorization.k8s.io/v1`, `verb: "create"`, `objectRef.resource: "clusterrolebindings"`) in an Amazon EKS cluster's Kubernetes API Server audit log (`/aws/eks/<cluster-name>/cluster`). Because Kubernetes RBAC lives inside the cluster API rather than AWS IAM, AWS CloudTrail never records `ClusterRoleBinding` creation—only EKS Control Plane `audit` logs capture it.

### Security Context

Binding `cluster-admin` to a compromised pod `ServiceAccount`, `system:authenticated`, `system:anonymous`, or a backdoor IAM/OIDC user establishes stealthy cluster-wide privilege escalation and persistence inside EKS (`T1098.006`) that survives subsequent AWS IAM or EKS Access Entry cleanup. This gives full 3-cloud Kubernetes RBAC persistence coverage alongside GCP GKE `clusterrolebindings.create` and Azure AKS `AKSAuditAdmin` `clusterrolebindings`. Helm releases and GitOps controllers (ArgoCD/Flux) also create `ClusterRoleBinding` resources legitimately, so prioritize `roleRef.name == "cluster-admin"`, interactive `kubectl` user agents, and bindings targeting `default` service accounts or `system:anonymous`.

### Log Source

Amazon EKS Control Plane Audit Logs (`audit` log type), stored in CloudWatch Logs `/aws/eks/<cluster-name>/cluster` (`kube-apiserver-audit-*` stream). **Not enabled by default:** enable `audit` logging on every EKS cluster, and monitor `create`, `update`, and `patch` verbs on `clusterrolebindings` and `clusterroles`.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `verb` | Operation (`create`, `update`, or `patch`) paired with `objectRef.resource: "clusterrolebindings"`. |
| `objectRef.name` | Name of the newly created `ClusterRoleBinding` (paired with `objectRef.apiGroup: "rbac.authorization.k8s.io"`). |
| `user.extra` | `user.extra.arn` maps the Kubernetes creator back to the exact AWS IAM user/role ARN. |
| `requestObject.roleRef` | Identifies the bound `ClusterRole` (alert immediately on `cluster-admin`) paired with `requestObject.subjects`. |
| `sourceIPs` | Source IP submitting the RBAC change; correlate with `userAgent`. |
| `responseStatus.code` | `201` Created confirms the binding was applied; `403` indicates denied escalation. |

### What to Investigate

1. Inspect `requestObject.roleRef` and `requestObject.subjects` (or run `kubectl get clusterrolebinding <name> -o yaml`) to confirm whether `cluster-admin` or wildcard permissions were bound to an unauthorized ServiceAccount, IAM identity, or `system:anonymous`.
2. Check AWS CloudTrail for how the actor reached cluster-admin in the first place: [CreateAccessEntry](/events/aws-createaccessentry/), [AssociateAccessPolicy](/events/aws-associateaccesspolicy/), or [UpdateClusterConfig](/events/aws-updateclusterconfig/).
3. Search EKS audit logs for subsequent actions performed by the newly bound subject, especially [EKS pods/exec](/events/aws-eks-kube-audit-pods-exec/), `secrets` enumeration, or DaemonSet deployments.
4. Delete unauthorized `ClusterRoleBinding` objects and audit all existing `cluster-admin` bindings plus EKS Access Entries / `aws-auth` ConfigMap entries.

### Sample Event

**Synthetic scenario.** AWS IAM user `arn:aws:iam::555123456789:user/draco` creates a `ClusterRoleBinding` (`draco-cluster-admin-binding`) granting `cluster-admin` to the `default` ServiceAccount in `prod-payments`. Exact `requestObject` logging depth under EKS's default audit policy remains unverified against a live lab capture.

```json
{
  "kind": "Event",
  "apiVersion": "audit.k8s.io/v1",
  "level": "Request",
  "auditID": "90000000-0000-4000-8000-000300000191",
  "stage": "ResponseComplete",
  "requestURI": "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings",
  "verb": "create",
  "user": {
    "username": "arn:aws:iam::555123456789:user/draco",
    "uid": "aws-iam-authenticator:555123456789:AIDADRACOMALFOYBADGY2",
    "groups": [
      "system:masters",
      "system:authenticated"
    ],
    "extra": {
      "accessKeyId": [
        "AKIADRACOMALFOYEXMP5"
      ],
      "arn": [
        "arn:aws:iam::555123456789:user/draco"
      ],
      "canonicalArn": [
        "arn:aws:iam::555123456789:user/draco"
      ]
    }
  },
  "sourceIPs": [
    "203.0.113.66"
  ],
  "userAgent": "kubectl/v1.31.2 (linux/amd64) kubernetes/582467c",
  "objectRef": {
    "resource": "clusterrolebindings",
    "name": "draco-cluster-admin-binding",
    "apiGroup": "rbac.authorization.k8s.io",
    "apiVersion": "v1"
  },
  "requestObject": {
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
  "responseStatus": {
    "metadata": {},
    "code": 201
  },
  "requestReceivedTimestamp": "2026-04-15T21:11:02.418204Z",
  "stageTimestamp": "2026-04-15T21:11:02.441908Z",
  "annotations": {
    "authorization.k8s.io/decision": "allow",
    "authorization.k8s.io/reason": ""
  }
}
```

### Sources

- [Amazon EKS control plane logging (Audit logs)](https://docs.aws.amazon.com/eks/latest/userguide/control-plane-logs.html)
- [Kubernetes RBAC Authorization](https://kubernetes.io/docs/reference/access-authn-authz/rbac/)
- [MITRE ATT&CK T1098.006](https://attack.mitre.org/techniques/T1098/006/)
