---
title: UpdateClusterConfig
description: "Modifies Amazon EKS cluster networking, API server public access CIDRs, authentication mode, or control-plane audit logging."
tactics:
  - defense-impairment
techniques:
  - T1685.002
  - T1686.001
csp: AWS
service: AWS - EKS
tags: ["AWS", "EKS", "Kubernetes"]
reviewNote: "Full audit reviewed: November 30, 2026 (AWS docs & MITRE ATT&CK v19.1). Sample is synthetic; UpdateClusterConfig requestParameters nested logging/resourcesVpcConfig serialization awaits lab capture."
---

### Event

Updates runtime security configuration on an Amazon EKS cluster (`eks:UpdateClusterConfig`), including flipping `resourcesVpcConfig.endpointPublicAccess` from `false` to `true`, widening `publicAccessCidrs` to `0.0.0.0/0`, disabling Kubernetes control-plane audit logs (`logging.clusterLogging[].enabled: false` for `types: ["audit", "authenticator"]`), or changing `accessConfig.authenticationMode`. Amazon EKS accepts only **one** update category per `UpdateClusterConfig` call (`EndpointAccessUpdate`, `LoggingUpdate`, `AccessConfigUpdate`, etc.); combining `resourcesVpcConfig` and `logging` in a single request fails with HTTP 400 `ClientException` (`Only one type of update can be allowed.`).

### Security Context

Weakening an EKS cluster's control plane supports both cloud firewall impairment (`T1686.001`) and cloud logging disablement (`T1685.002`), directly mirroring GCP's `ClusterManager.UpdateCluster`. An attacker who holds EKS IAM write access—but cannot reach a private-only EKS API server from external infrastructure—can issue sequential `UpdateClusterConfig` calls to disable `audit`/`authenticator` CloudWatch logs (`LoggingUpdate`) and expose `endpointPublicAccess: true` with `0.0.0.0/0` (`EndpointAccessUpdate`) before granting themselves cluster-admin access and executing inside pods unseen. Platform engineering upgrades and Terraform applies also call `UpdateClusterConfig`, so focus detections on `endpointPublicAccess: true`, `0.0.0.0/0` CIDRs, or any `enabled: false` toggle inside `clusterLogging`.

### Log Source

AWS CloudTrail management event (`managementEvent: true`) with `eventSource: eks.amazonaws.com` and `eventName: UpdateClusterConfig`. Inspect `requestParameters.name`, `requestParameters.resourcesVpcConfig`, and `requestParameters.logging.clusterLogging`.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `requestParameters.name` | Target Amazon EKS cluster whose networking or logging posture changed. |
| `requestParameters.resourcesVpcConfig.endpointPublicAccess` | Switching to `true` exposes the Kubernetes API endpoint publicly; inspect `publicAccessCidrs` for `0.0.0.0/0` or unfamiliar IPs. |
| `requestParameters.logging.clusterLogging` | Captures control-plane log types (`audit`, `authenticator`, `api`) toggled to `enabled: false`. |
| `userIdentity.arn` | IAM principal altering EKS security settings; compare against IaC deployment roles. |
| `sourceIPAddress` | Source IP making the call; check if it matches newly added `publicAccessCidrs`. |
| `responseElements.update.id` | Asynchronous EKS update ID for confirming completion via `DescribeUpdate`. |

### What to Investigate

1. Inspect `requestParameters.resourcesVpcConfig` (`endpointPublicAccess`, `publicAccessCidrs`) and `requestParameters.logging.clusterLogging` (`enabled: false` on `audit` or `authenticator`).
2. Check for immediate follow-on EKS privilege escalation in CloudTrail: [CreateAccessEntry](/events/aws-createaccessentry/) and [AssociateAccessPolicy](/events/aws-associateaccesspolicy/).
3. If `audit` logging was disabled, remember CloudWatch `/aws/eks/<cluster>/cluster` stops recording [EKS pods/exec](/events/aws-eks-kube-audit-pods-exec/) and [EKS clusterrolebindings](/events/aws-eks-kube-audit-clusterrolebindings-create/)—re-enable audit logs immediately and inspect live cluster RBAC (`kubectl get clusterrolebindings`) and running pods for tampering.
4. Restore private-only endpoint restrictions or strict allowlisted CIDRs via IaC.

### Sample Event

**Synthetic scenario.** Draco submits a `LoggingUpdate` call on EKS cluster `prod-payments-eks` to disable `audit` and `authenticator` control-plane logging (modifying `resourcesVpcConfig` requires a separate sequential `EndpointAccessUpdate` call after the first update completes). Exact CloudTrail field serialization remains unverified against a live lab capture.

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
  "eventTime": "2026-04-15T20:35:40Z",
  "eventSource": "eks.amazonaws.com",
  "eventName": "UpdateClusterConfig",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "203.0.113.66",
  "userAgent": "aws-cli/2.15.30 Python/3.11.8 Linux/6.1.0-18-cloud-amd64 exe/x86_64.ubuntu.22 prompt/off command/eks.update-cluster-config",
  "requestParameters": {
    "name": "prod-payments-eks",
    "logging": {
      "clusterLogging": [
        {
          "types": [
            "audit",
            "authenticator"
          ],
          "enabled": false
        }
      ]
    }
  },
  "responseElements": {
    "update": {
      "id": "90000000-0000-4000-8000-000300000060",
      "status": "InProgress",
      "type": "LoggingUpdate"
    }
  },
  "requestID": "90000000-0000-4000-8000-000300000061",
  "eventID": "90000000-0000-4000-8000-000300000062",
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

- [Amazon EKS API: UpdateClusterConfig](https://docs.aws.amazon.com/eks/latest/APIReference/API_UpdateClusterConfig.html)
- [Amazon EKS control plane logging](https://docs.aws.amazon.com/eks/latest/userguide/control-plane-logs.html)
- [MITRE ATT&CK T1685.002](https://attack.mitre.org/techniques/T1685/002/)
- [MITRE ATT&CK T1686.001](https://attack.mitre.org/techniques/T1686/001/)
