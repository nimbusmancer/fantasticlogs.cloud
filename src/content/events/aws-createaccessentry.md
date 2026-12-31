---
title: CreateAccessEntry
description: "Creates an EKS access entry for an existing IAM principal."
tactics:
  - persistence
  - privilege-escalation
techniques:
  - T1098.006
csp: AWS
service: AWS - EKS
tags: ["AWS", "EKS"]
reviewNote: "Full audit reviewed: December 31, 2026 (AWS docs & MITRE ATT&CK v19.1). Sample is synthetic; EKS timestamp and ARN format await lab capture."
---

### Event

Associates an IAM principal with an Amazon EKS cluster using native EKS access-entry authentication (available when the cluster authentication mode is `API` or `API_AND_CONFIG_MAP`). A `STANDARD` entry can map the principal to Kubernetes groups, be paired with EKS access policies via `AssociateAccessPolicy`, or both. A group name grants no Kubernetes privileges unless matching RBAC bindings exist; creating the entry does not create IAM credentials.

### Security Context

Unauthorized EKS access-entry creation can establish persistent Kubernetes cluster access or elevate cluster privileges (`T1098.006`, Additional Container Cluster Roles) without modifying the legacy `aws-auth` ConfigMap. Attackers frequently follow `CreateAccessEntry` with `AssociateAccessPolicy` (for example, attaching `AmazonEKSClusterAdminPolicy`). Actual cluster impact depends on RBAC bindings and associated EKS access policies.

### Log Source

AWS CloudTrail management event (`readOnly: false`) with `eventSource: eks.amazonaws.com` and `eventName: CreateAccessEntry`. Because the EKS REST endpoint is `POST /clusters/{name}/access-entries`, CloudTrail serializes the URI path parameter as `requestParameters.name` (while `clusterName` appears in `responseElements.accessEntry.clusterName`). Inspect `errorCode`/`errorMessage` and check follow-up `AssociateAccessPolicy` calls and Kubernetes API server audit logs (note: EKS control-plane `audit` logging is **disabled by default** and must be explicitly enabled on the cluster to observe subsequent Kubernetes API activity).

### Key Fields

| Field | Investigation value |
| --- | --- |
| `requestParameters.name`, `requestParameters.principalArn`, `requestParameters.type` | Target EKS cluster (`name` in the request URI path; `responseElements.accessEntry.clusterName` in the response), mapped IAM user/role ARN, and access-entry type (`STANDARD`, node types). |
| `requestParameters.kubernetesGroups` | Mapped Kubernetes group names to resolve against cluster `RoleBinding`/`ClusterRoleBinding` objects. |
| `responseElements.accessEntry.accessEntryArn`, `responseElements.accessEntry.username` | Created EKS access entry ARN and mapped Kubernetes username. |
| `userIdentity`, `eventTime`, `awsRegion`, `eventID`, `requestID` | Caller/credential context, timeline, Region, and correlation identifiers. |
| `errorCode`, `errorMessage` | Distinguish rejected attempts from created entries. |

### What to Investigate

1. Confirm the recorded outcome and compare caller, `principalArn`, cluster, and timing with approved cluster onboarding or IaC runs.
2. Check for an immediate follow-up [AssociateAccessPolicy](/events/aws-associateaccesspolicy/) call granting `AmazonEKSClusterAdminPolicy` or `AmazonEKSAdminPolicy` (and inspect its `accessScope`).
3. Resolve any `kubernetesGroups` against Kubernetes `ClusterRoleBinding`/`RoleBinding` manifests (note that EKS explicitly rejects `system:`-prefixed group names like `system:masters` on `STANDARD` access entries, so inspect custom group names bound to `cluster-admin` alongside `AssociateAccessPolicy` grants).
4. Correlate EKS control-plane Kubernetes audit logs for subsequent API calls made as the mapped principal.

### Sample Event

**Synthetic scenario.** An IAM user (`draco`) creates a `STANDARD` EKS access entry mapping himself to `incident-reviewers` on `demiguise-prod`. No RBAC binding or `AssociateAccessPolicy` call is shown, so cluster privileges are not established by this record alone. Exact EKS `createdAt` timestamp encoding and `accessEntryArn` format have not been verified against a lab capture.

```json
{
  "eventVersion": "1.09",
  "userIdentity": {
    "type": "IAMUser",
    "principalId": "AIDADRACOMALFOYBADGY2",
    "arn": "arn:aws:iam::555123456789:user/draco",
    "accountId": "555123456789",
    "accessKeyId": "AKIADRACOMALFOYEXMP5",
    "userName": "draco"
  },
  "eventTime": "2026-04-15T21:34:21Z",
  "eventSource": "eks.amazonaws.com",
  "eventName": "CreateAccessEntry",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "203.0.113.66",
  "userAgent": "aws-cli/2.15.30 Python/3.11.8 Linux/6.1.0-18-cloud-amd64 exe/x86_64.ubuntu.22 prompt/off command/eks.create-access-entry",
  "requestParameters": {
    "principalArn": "arn:aws:iam::555123456789:user/draco",
    "kubernetesGroups": [
      "incident-reviewers"
    ],
    "type": "STANDARD",
    "clientRequestToken": "60000000-0000-4000-8000-001010011010",
    "name": "demiguise-prod"
  },
  "responseElements": {
    "accessEntry": {
      "clusterName": "demiguise-prod",
      "principalArn": "arn:aws:iam::555123456789:user/draco",
      "kubernetesGroups": [
        "incident-reviewers"
      ],
      "accessEntryArn": "arn:aws:eks:us-east-1:555123456789:access-entry/demiguise-prod/user/555123456789/draco/60000000-0000-4000-8000-001010011010",
      "createdAt": 1776288861.0,
      "modifiedAt": 1776288861.0,
      "tags": {},
      "username": "arn:aws:iam::555123456789:user/draco",
      "type": "STANDARD"
    }
  },
  "requestID": "90000000-0000-4000-8000-000001111100",
  "eventID": "90000000-0000-4000-8000-000001111101",
  "readOnly": false,
  "eventType": "AwsApiCall",
  "managementEvent": true,
  "recipientAccountId": "555123456789",
  "eventCategory": "Management",
  "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "eks.us-east-1.amazonaws.com"
  }
}
```

### Sources

- [CreateAccessEntry API](https://docs.aws.amazon.com/eks/latest/APIReference/API_CreateAccessEntry.html)
- [Creating EKS access entries](https://docs.aws.amazon.com/eks/latest/userguide/creating-access-entries.html)
- [Granting IAM users access to Kubernetes](https://docs.aws.amazon.com/eks/latest/userguide/grant-k8s-access.html)
- [MITRE ATT&CK T1098.006](https://attack.mitre.org/techniques/T1098/006/)
