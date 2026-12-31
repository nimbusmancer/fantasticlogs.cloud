---
title: "EKS Kubernetes Audit: pods/exec (get / create)"
description: "Records a Kubernetes API Server audit event in Amazon EKS CloudWatch Logs for executing an interactive shell or command inside a running pod."
tactics:
  - execution
techniques:
  - T1609
csp: AWS
service: AWS - EKS
tags: ["AWS", "EKS", "Kubernetes"]
reviewNote: "Full audit reviewed: December 31, 2026 (AWS docs & MITRE ATT&CK v19.1). Sample is synthetic; EKS CloudWatch kube-apiserver-audit user.extra ARN mapping and ResponseStarted staging await lab capture."
---

### Event

Records a Kubernetes API Server audit event (`apiVersion: audit.k8s.io/v1`, `kind: Event`) delivered to Amazon CloudWatch Logs (`/aws/eks/<cluster-name>/cluster`, log stream `kube-apiserver-audit-*`) whenever a user or workload invokes `kubectl exec` (`objectRef.resource: "pods"`, `objectRef.subresource: "exec"`) inside a running Amazon EKS pod. **Kubernetes 1.30+ protocol nuance:** modern `kubectl` (1.30/1.31+) defaults to WebSocket exec streaming and emits `verb: "get"`, whereas older SPDY clients emit `verb: "create"`—detections must match `verb in ("create", "get")` on `objectRef.subresource == "exec"`. AWS CloudTrail does **not** log in-cluster Kubernetes API actions such as `pods/exec`—only EKS control-plane audit logs capture this activity.

### Security Context

Interactive container shell execution via `pods/exec` (`T1609`) gives attackers immediate access to mounted Kubernetes Secrets, IAM Roles for Service Accounts (IRSA) / EKS Pod Identity OIDC tokens, node IMDS (if IMDSv2 hop limit is >1), and privileged container escape paths—providing full cross-cloud Kubernetes parity with GCP GKE `io.k8s.core.v1.pods.exec.(create|get)` and Azure AKS `AKSAudit` `pods/exec`. Because `kubectl exec` upgrades to WebSocket/SPDY (`responseStatus.code: 101`), EKS audit logs reveal the initial command in `requestURI` (for example, `command=%2Fbin%2Fsh`) and the AWS IAM ARN mapped in `user.extra["arn"]`, but **never** record interactive keystrokes or shell output.

### Log Source

Amazon EKS Control Plane Audit Logs (`audit` log type), streamed to Amazon CloudWatch Logs group `/aws/eks/<cluster-name>/cluster` (`kube-apiserver-audit-*` stream). **CloudWatch export is not enabled by default:** it must be enabled per cluster (`UpdateClusterConfig` with `logging.clusterLogging: [{"types": ["audit"], "enabled": true}]`) for SIEM/CloudWatch ingestion. Separately, Amazon GuardDuty EKS Audit Log Monitoring ingests Kubernetes audit logs directly from the EKS control plane even when CloudWatch `audit` log export is turned off.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `verb` | API action (`get` for Kubernetes 1.30+ WebSocket `kubectl exec`, or `create` for legacy SPDY; match `verb in ("create", "get")` paired with `objectRef.resource: "pods"` and `objectRef.subresource: "exec"`). |
| `requestURI` | Full API path and query parameters exposing target namespace, pod, container, and `command=` arguments. |
| `user.extra` | Critical AWS attribution: `user.extra.arn` and `user.extra.canonicalArn` map the Kubernetes request directly back to the authenticating AWS IAM user/role ARN. |
| `sourceIPs` | Client source IP connecting to the EKS API server. |
| `objectRef.namespace` | Target Kubernetes namespace (paired with `objectRef.name` for the pod; prioritize `kube-system` and production namespaces). |
| `responseStatus.code` | `101` (Switching Protocols) confirms an active interactive exec stream; `403` indicates RBAC denial. |

### What to Investigate

1. Decode `requestURI` (`command=`, `container=`, `tty=`) and verify `user.extra.arn` against authorized SRE/on-call engineers.
2. Check CloudTrail for preceding EKS access-control or exposure changes: [CreateAccessEntry](/events/aws-createaccessentry/), [AssociateAccessPolicy](/events/aws-associateaccesspolicy/), or [UpdateClusterConfig](/events/aws-updateclusterconfig/).
3. Search `/aws/eks/<cluster>/cluster` audit logs for the same `user.extra.arn` and `sourceIPs` for companion [EKS clusterrolebindings creation](/events/aws-eks-kube-audit-clusterrolebindings-create/), `secrets` reads, `pods/portforward`, or privileged pod launches.
4. Pivot in CloudTrail on the pod's IRSA / Pod Identity IAM role ARN (and worker node EC2 instance profile) to spot API calls made using tokens stolen from inside the container, and inspect GuardDuty Runtime Monitoring / EDR alerts.

### Sample Event

**Synthetic scenario.** AWS IAM user `arn:aws:iam::555123456789:user/draco` opens an interactive `/bin/sh` session inside pod `payments-api-6d9f4b8c7d-xk2p9` in the `prod-payments` namespace of an EKS cluster from external IP `203.0.113.66` using `kubectl/v1.31.2` (WebSocket `verb: "get"`; legacy SPDY clients emit `verb: "create"`). Exact `user.extra` keys across EKS Access Entries versus legacy `aws-auth` ConfigMap mappings remain unverified against a live lab capture.

```json
{
  "kind": "Event",
  "apiVersion": "audit.k8s.io/v1",
  "level": "Metadata",
  "auditID": "90000000-0000-4000-8000-000300000181",
  "stage": "ResponseStarted",
  "requestURI": "/api/v1/namespaces/prod-payments/pods/payments-api-6d9f4b8c7d-xk2p9/exec?command=%2Fbin%2Fsh&container=payments-api&stdin=true&stdout=true&tty=true",
  "verb": "get",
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
    "resource": "pods",
    "namespace": "prod-payments",
    "name": "payments-api-6d9f4b8c7d-xk2p9",
    "apiVersion": "v1",
    "subresource": "exec"
  },
  "responseStatus": {
    "metadata": {},
    "code": 101
  },
  "requestReceivedTimestamp": "2026-04-15T21:10:14.210482Z",
  "stageTimestamp": "2026-04-15T21:10:14.319022Z",
  "annotations": {
    "authorization.k8s.io/decision": "allow",
    "authorization.k8s.io/reason": ""
  }
}
```

### Sources

- [Amazon EKS control plane logging (Audit logs)](https://docs.aws.amazon.com/eks/latest/userguide/control-plane-logs.html)
- [Amazon EKS API: UpdateClusterConfig](https://docs.aws.amazon.com/eks/latest/APIReference/API_UpdateClusterConfig.html)
- [Kubernetes Auditing documentation](https://kubernetes.io/docs/tasks/debug/debug-cluster/audit/)
- [MITRE ATT&CK T1609](https://attack.mitre.org/techniques/T1609/)
