---
title: ModifyInstanceMetadataOptions
description: "Modifies Instance Metadata Service (IMDS) settings on a running or stopped EC2 instance."
tactics:
  - defense-impairment
  - credential-access
techniques:
  - T1689
  - T1552.005
csp: AWS
service: AWS - EC2
tags: ["AWS", "EC2"]
reviewNote: "Full audit reviewed: November 30, 2026 (AWS docs & MITRE ATT&CK v19.1). Sample is synthetic; EC2 Query wrapper nesting requires lab capture."
---

### Event

Updates EC2 Instance Metadata Service (IMDS) configuration on an existing instance — including `httpTokens` (`required` for IMDSv2-only vs. `optional` allowing IMDSv1), `httpPutResponseHopLimit` (TTL hop limit controlling whether containers/proxies behind NAT can fetch IMDSv2 tokens), and `httpEndpoint` (`enabled` vs. `disabled`). Changes take effect without restarting the instance.

### Security Context

Enforcing IMDSv2 (`httpTokens: required` with `httpPutResponseHopLimit: 1`) is a primary cloud control against SSRF and container-based instance-role credential theft. An attacker who downgrades `httpTokens` to `optional`, re-enables a disabled `httpEndpoint`, or raises `httpPutResponseHopLimit` (e.g., to `2` or higher) performs a downgrade attack (`T1689`) to facilitate Cloud Instance Metadata API credential access (`T1552.005`). Legacy application compatibility work can legitimately loosen IMDS settings, so verify change approval and prior configuration.

### Log Source

AWS CloudTrail management event with `eventSource: ec2.amazonaws.com` and `eventName: ModifyInstanceMetadataOptions`. Inspect `requestParameters` and `responseElements` (note `state: pending` transitions asynchronously to `applied`), plus `errorCode` and `errorMessage`.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `requestParameters.ModifyInstanceMetadataOptionsRequest` | Target `InstanceId`, `HttpTokens` (`optional` = IMDSv1 downgrade), `HttpPutResponseHopLimit`, and `HttpEndpoint` (exact EC2 wrapper nesting requires lab capture). |
| `responseElements.ModifyInstanceMetadataOptionsResponse` | Resulting `instanceMetadataOptions` (`state: pending`, `httpTokens`, `httpPutResponseHopLimit`). |
| `userIdentity`, `sourceIPAddress`, `userAgent` | Caller attribution and supporting client context. |
| `eventTime`, `awsRegion`, `recipientAccountId`, `requestID`, `eventID` | Timeline, EC2 Region, account, and correlation identifiers. |
| `errorCode`, `errorMessage` | Distinguish `UnauthorizedOperation` or `DryRunOperation` from applied downgrades. |

### What to Investigate

1. Compare requested `HttpTokens`, `HttpEndpoint`, and `HttpPutResponseHopLimit` against security baselines and change tickets; flag any downgrade from `required` → `optional` or hop-limit increase.
2. Identify the IAM role attached to `InstanceId` (`DescribeInstances`) and review its effective permissions.
3. Search CloudTrail after `eventTime` for calls by that instance's `AssumedRole` (`sessionName` matching `InstanceId`) showing `userIdentity.sessionContext.ec2RoleDelivery: "1.0"` (IMDSv1) or originating from external IPs.
4. Correlate web-application/WAF logs for SSRF attempts and nearby [AssociateIamInstanceProfile](/events/aws-associateiaminstanceprofile/) or [ReplaceIamInstanceProfileAssociation](/events/aws-replaceiaminstanceprofileassociation/) events.

### Sample Event

**Synthetic scenario.** Draco downgrades IMDS on `i-0123456789abcdef0` to `HttpTokens: optional` and raises `HttpPutResponseHopLimit` to `2` using a long-term IAM user access key. Exact EC2 Query wrapper nesting remains unverified against a captured event.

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
  "eventTime": "2026-04-15T20:16:33Z",
  "eventSource": "ec2.amazonaws.com",
  "eventName": "ModifyInstanceMetadataOptions",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "203.0.113.66",
  "userAgent": "aws-cli/2.15.30 Python/3.11.8 Linux/6.1.0-18-cloud-amd64 exe/x86_64.ubuntu.22 prompt/off command/ec2.modify-instance-metadata-options",
  "requestParameters": {
    "ModifyInstanceMetadataOptionsRequest": {
      "InstanceId": "i-0123456789abcdef0",
      "HttpTokens": "optional",
      "HttpPutResponseHopLimit": 2,
      "HttpEndpoint": "enabled"
    }
  },
  "responseElements": {
    "ModifyInstanceMetadataOptionsResponse": {
      "requestId": "90000000-0000-4000-8000-000200000120",
      "instanceId": "i-0123456789abcdef0",
      "instanceMetadataOptions": {
        "state": "pending",
        "httpTokens": "optional",
        "httpPutResponseHopLimit": 2,
        "httpEndpoint": "enabled"
      }
    }
  },
  "requestID": "90000000-0000-4000-8000-000200000120",
  "eventID": "90000000-0000-4000-8000-000200000121",
  "readOnly": false,
  "eventType": "AwsApiCall",
  "managementEvent": true,
  "recipientAccountId": "555123456789",
  "eventCategory": "Management",
  "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "ec2.us-east-1.amazonaws.com"
  }
}
```

### Sources

- [ModifyInstanceMetadataOptions API](https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_ModifyInstanceMetadataOptions.html)
- [Configure the Instance Metadata Service options](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/configuring-instance-metadata-options.html)
- [EC2 CloudTrail logging](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/monitor-with-cloudtrail.html)
- [MITRE ATT&CK T1689](https://attack.mitre.org/techniques/T1689/)
- [MITRE ATT&CK T1552.005](https://attack.mitre.org/techniques/T1552/005/)
