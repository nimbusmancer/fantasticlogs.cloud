---
title: AssociateAccessPolicy
description: "Associates an Amazon EKS access policy with an existing cluster access entry for an IAM principal."
tactics:
  - persistence
  - privilege-escalation
techniques:
  - T1098.006
csp: AWS
service: AWS - EKS
tags: ["AWS", "EKS"]
reviewNote: "Full audit reviewed: December 31, 2026 (AWS docs & MITRE ATT&CK v19.1). Sample is synthetic; exact AssociateAccessPolicy response timestamp encoding requires lab capture."
---

### Event

Associates an AWS-managed EKS access policy (such as `AmazonEKSClusterAdminPolicy`, `AmazonEKSAdminPolicy`, `AmazonEKSEditPolicy`, or `AmazonEKSViewPolicy`) with an IAM user or role that has an EKS access entry (`CreateAccessEntry`), scoped either to the entire `cluster` or to specific Kubernetes `namespaces`. This API grants Kubernetes RBAC-equivalent authorization directly through the AWS control plane without editing the legacy `aws-auth` ConfigMap or Kubernetes `ClusterRoleBinding` manifests.

### Security Context

Granting `AmazonEKSClusterAdminPolicy` (at `accessScope.type: cluster`) via `AssociateAccessPolicy` gives an IAM principal full cluster-admin control over all pods, secrets, and nodes in the EKS cluster — a primary AWS container privilege-escalation and persistence vector (T1098.006 — Additional Container Cluster Roles). Platform engineering and IaC cluster onboarding use the same API, so validate against approved cluster-admin grants.

### Log Source

AWS CloudTrail management event with `eventSource: eks.amazonaws.com` and `eventName: AssociateAccessPolicy`. Check `errorCode`, `errorMessage`, and `responseElements.associatedAccessPolicy`. Note that because the EKS REST endpoint is `POST /clusters/{name}/access-entries/{principalArn}/access-policies`, CloudTrail serializes the cluster path parameter as `requestParameters.name` (while `clusterName` appears in `responseElements.clusterName`) and URL-encodes `requestParameters.principalArn` (whereas `responseElements.principalArn` is unencoded). Subsequent Kubernetes API calls are logged in EKS Control Plane Audit Logs (CloudWatch Logs), not CloudTrail, and EKS control-plane `audit` log export is disabled by default (opt-in per cluster via `UpdateClusterConfig`).

### Key Fields

| Field | Investigation value |
| --- | --- |
| `requestParameters.name`, `responseElements.clusterName` | Target EKS cluster receiving the access-policy binding (`name` in the URI path parameter; `clusterName` in the response). |
| `requestParameters.principalArn`, `responseElements.principalArn` | IAM user or role ARN receiving Kubernetes permissions (`requestParameters.principalArn` is URL-encoded from the URI path; `responseElements.principalArn` is unencoded—watch self-assignment or external principals). |
| `requestParameters.policyArn` | EKS access policy granted (highest risk: `AmazonEKSClusterAdminPolicy` and `AmazonEKSAdminPolicy`). |
| `requestParameters.accessScope` | Scope boundary (`type: cluster` vs. `type: namespace` + `namespaces` list). |
| `userIdentity`, `sourceIPAddress`, `userAgent` | Caller attribution and supporting client context. |
| `eventTime`, `awsRegion`, `recipientAccountId`, `requestID`, `eventID` | Timeline, EKS Region, account, and correlation identifiers. |
| `errorCode`, `errorMessage` | Distinguish `ResourceNotFoundException` or `AccessDeniedException` from applied policy grants. |

### What to Investigate

1. Confirm the outcome and match the caller, `principalArn`, `policyArn`, and `accessScope` against approved cluster administration records.
2. Correlate the preceding [CreateAccessEntry](/events/aws-createaccessentry/) call for `principalArn` on `clusterName`.
3. Inspect EKS Control Plane Audit Logs (CloudWatch `/aws/eks/<clusterName>/cluster`) immediately after `eventTime` for Kubernetes secret reads, [EKS pods/exec](/events/aws-eks-kube-audit-pods-exec/), [EKS ClusterRoleBinding creation](/events/aws-eks-kube-audit-clusterrolebindings-create/), or companion [UpdateClusterConfig](/events/aws-updateclusterconfig/) exposure changes.
4. Verify current cluster bindings with `ListAssociatedAccessPolicies` and revoke unauthorized grants via `DisassociateAccessPolicy` / `DeleteAccessEntry`.

### Sample Event

**Synthetic scenario.** Draco associates `AmazonEKSClusterAdminPolicy` at `cluster` scope with his own IAM user ARN on `prod-payments-eks` using a long-term IAM user access key. Exact `associatedAt`/`modifiedAt` timestamp encoding remains unverified against a captured event.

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
  "eventTime": "2026-04-15T19:41:18Z",
  "eventSource": "eks.amazonaws.com",
  "eventName": "AssociateAccessPolicy",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "203.0.113.66",
  "userAgent": "aws-cli/2.15.30 Python/3.11.8 Linux/6.1.0-18-cloud-amd64 exe/x86_64.ubuntu.22 prompt/off command/eks.associate-access-policy",
  "requestParameters": {
    "name": "prod-payments-eks",
    "principalArn": "arn%3Aaws%3Aiam%3A%3A555123456789%3Auser%2Fdraco",
    "policyArn": "arn:aws:eks::aws:cluster-access-policy/AmazonEKSClusterAdminPolicy",
    "accessScope": {
      "type": "cluster"
    }
  },
  "responseElements": {
    "clusterName": "prod-payments-eks",
    "principalArn": "arn:aws:iam::555123456789:user/draco",
    "associatedAccessPolicy": {
      "policyArn": "arn:aws:eks::aws:cluster-access-policy/AmazonEKSClusterAdminPolicy",
      "accessScope": {
        "type": "cluster"
      },
      "associatedAt": "Apr 15, 2026 7:41:18 PM",
      "modifiedAt": "Apr 15, 2026 7:41:18 PM"
    }
  },
  "requestID": "90000000-0000-4000-8000-000200000130",
  "eventID": "90000000-0000-4000-8000-000200000131",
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

- [AssociateAccessPolicy API](https://docs.aws.amazon.com/eks/latest/APIReference/API_AssociateAccessPolicy.html)
- [Grant IAM users access to Kubernetes with EKS access entries](https://docs.aws.amazon.com/eks/latest/userguide/access-entries.html)
- [EKS CloudTrail logging](https://docs.aws.amazon.com/eks/latest/userguide/logging-using-cloudtrail.html)
- [MITRE ATT&CK T1098.006](https://attack.mitre.org/techniques/T1098/006/)
