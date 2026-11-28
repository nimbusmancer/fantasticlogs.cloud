---
title: CreateNetworkAclEntry
description: Adds an inbound or outbound allow/deny rule to a VPC network ACL.
tactics:
  - defense-impairment
techniques:
  - T1686.001
csp: AWS
service: AWS - EC2
tags: ["AWS", "EC2"]
reviewNote: "Full audit reviewed: November 27, 2026 (AWS docs & MITRE ATT&CK v19.1). Sample is synthetic; not lab-captured."
---

### Event

Adds a numbered rule to a VPC network ACL. Rules are evaluated in ascending `ruleNumber` order until the first match. Because NACLs are stateless and apply to all associated subnets, both inbound and outbound rules affect bidirectional traffic.

### Security Context

An unauthorized `allow` rule with a lower rule number can bypass later `deny` rules (`T1686.001`); an unauthorized `deny` can also disrupt traffic. Approved network maintenance produces the same event.

### Log Source

AWS CloudTrail management event (`readOnly: false`) with `eventSource: ec2.amazonaws.com` and `eventName: CreateNetworkAclEntry`. Search regional Event history or retained management-event logs; `errorCode: DryRunOperation` reports sufficient permissions without modifying the ACL.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `requestParameters.networkAclId` | Target NACL and its associated subnets. |
| `requestParameters.ruleNumber`, `requestParameters.egress` | Evaluation precedence (ascending) and traffic direction (`false` = inbound, `true` = outbound). |
| `requestParameters.ruleAction`, `requestParameters.protocol`, `requestParameters.cidrBlock` | Allow/deny decision, protocol (`"-1"` = all), and CIDR match (inspect port/ICMP fields when present). |
| `userIdentity`, `eventTime`, `sourceIPAddress`, `userAgent` | Attribute the request and compare with approved network changes. |
| `awsRegion`, `recipientAccountId`, `eventID`, `requestID` | Scope the account, Region, and correlation identifiers. |
| `errorCode`, `errorMessage` | Distinguish rejection or dry-run checks from a completed rule addition. |

### What to Investigate

1. Confirm authorization, errors, and dry-run outcome. Verify the stored NACL rule table.
2. Compare the complete ordered rule list in the affected direction to see whether an earlier rule already matches.
3. Identify all associated subnets and evaluate return traffic, security groups, and route tables.
4. Correlate with [DeleteNetworkAclEntry](/events/aws-deletenetworkaclentry/) and VPC Flow Logs before assessing realized exposure.

### Sample Event

**Synthetic scenario.** An IAM user (`draco`) adds an inbound all-protocol (`"-1"`) `allow` entry at rule `90` for `203.0.113.66/32` on `acl-0123456789abcdef0`. Exact CloudTrail serialization has not been verified against a lab capture.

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
  "eventTime": "2026-04-15T23:46:09Z",
  "eventSource": "ec2.amazonaws.com",
  "eventName": "CreateNetworkAclEntry",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "203.0.113.66",
  "userAgent": "aws-cli/2.15.30 Python/3.11.8 Linux/6.1.0-18-cloud-amd64 exe/x86_64.ubuntu.22 prompt/off command/ec2.create-network-acl-entry",
  "requestParameters": {
    "networkAclId": "acl-0123456789abcdef0",
    "ruleNumber": 90,
    "protocol": "-1",
    "ruleAction": "allow",
    "egress": false,
    "cidrBlock": "203.0.113.66/32"
  },
  "responseElements": {
    "requestId": "90000000-0000-4000-8000-000010010010",
    "_return": true
  },
  "requestID": "90000000-0000-4000-8000-000010010010",
  "eventID": "90000000-0000-4000-8000-000010010011",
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

- [CreateNetworkAclEntry API](https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_CreateNetworkAclEntry.html)
- [Network ACL behavior](https://docs.aws.amazon.com/vpc/latest/userguide/vpc-network-acls.html)
- [CloudTrail logging](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/monitor-with-cloudtrail.html)
- [MITRE ATT&CK T1686.001](https://attack.mitre.org/techniques/T1686/001/)
