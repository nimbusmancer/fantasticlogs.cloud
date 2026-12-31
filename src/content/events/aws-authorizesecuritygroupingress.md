---
title: AuthorizeSecurityGroupIngress
description: Adds inbound allow rules to an EC2 security group.
tactics:
  - defense-impairment
techniques:
  - T1686.001
csp: AWS
service: AWS - EC2
tags: ["AWS", "EC2"]
reviewNote: "Full audit reviewed: December 31, 2026 (AWS docs & MITRE ATT&CK v19.1). Sample is synthetic; not lab-captured."
---

### Event

Adds inbound security-group rules. A broad source range permits matching traffic at the security-group layer; it does not by itself make the resource internet-reachable or authorize an application login.

### Security Context

Unauthorized exposure of administrative ports can weaken defenses. Approved access changes also use this API. Inspect resource attachments, routing, network ACLs, and host authentication. A generic AWS CLI user agent does not establish use of a specific offensive tool.

`T1686.001` applies when the change deliberately impairs cloud firewall controls; the API name alone does not establish malicious intent.

### Log Source

AWS CloudTrail management event (`readOnly: false`) with `eventSource: ec2.amazonaws.com` and `eventName: AuthorizeSecurityGroupIngress`. Search regional Event history or retained management-event logs, accounting for collection scope and retention. Unlike `AuthorizeSecurityGroupEgress`, this API supports both structured `ipPermissions` and flat top-level parameters (`cidrIp`, `ipProtocol`, `fromPort`, `toPort`, `sourceSecurityGroupName`, `sourceSecurityGroupOwnerId`) as well as `groupName` in the default VPC; SIEM and EventBridge rules must check both parameter shapes (or inspect `responseElements.securityGroupRuleSet`) to avoid bypass by flat-parameter calls. For APIs supporting dry runs, `errorCode: DryRunOperation` reports sufficient permissions without making the change.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `requestParameters.groupId`, `requestParameters.groupName` | Changed security group ID (or `groupName` when targeting a default-VPC security group by name). |
| `requestParameters.ipPermissions` (or flat `cidrIp`, `ipProtocol`, `fromPort`, `toPort`, `sourceSecurityGroupName`, `sourceSecurityGroupOwnerId`) | Source CIDRs or groups, protocol, and port scope. Flat-parameter invocations omit `ipPermissions` entirely and log top-level fields instead. |
| `responseElements.securityGroupRuleSet` | New rule IDs (`sgr-*`) and values, when recorded. |
| `userIdentity`, `eventTime`, `sourceIPAddress`, `userAgent` | Attribute the request and compare with approved work. |
| `awsRegion`, `recipientAccountId`, `eventID`, `requestID` | Scope the account, Region, and correlation identifiers. |
| `errorCode`, `errorMessage` | Distinguish rejection or dry-run checks from a completed change. |

### What to Investigate

1. Confirm approval and request outcome, including dry-run and duplicate-rule errors.
2. Identify attached network interfaces and compare the complete effective rule set before and after the change.
3. Verify routes, public addressing, network ACLs, listening services, and authentication requirements.
4. Correlate with [CreateNetworkAclEntry](/events/aws-createnetworkaclentry/) and host login evidence. A key-pair creation event alone does not establish an installed SSH key on an existing instance.

### Sample Event

**Synthetic scenario.** An IAM user (`draco`) adds inbound TCP 22 from `0.0.0.0/0` on `sg-0123456789abcdef0` using the structured `ipPermissions` form (flat-parameter calls instead log top-level `cidrIp`, `ipProtocol`, `fromPort`, and `toPort` without `ipPermissions`). No SSH session, installed key, or public route is demonstrated by this record alone. Exact CloudTrail serialization has not been verified against a lab capture.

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
  "eventTime": "2026-04-15T21:21:53Z",
  "eventSource": "ec2.amazonaws.com",
  "eventName": "AuthorizeSecurityGroupIngress",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "203.0.113.66",
  "userAgent": "aws-cli/2.15.30 Python/3.11.8 Linux/6.1.0-18-cloud-amd64 exe/x86_64.ubuntu.22 prompt/off command/ec2.authorize-security-group-ingress",
  "requestParameters": {
    "groupId": "sg-0123456789abcdef0",
    "ipPermissions": {
      "items": [
        {
          "ipProtocol": "tcp",
          "fromPort": 22,
          "toPort": 22,
          "groups": {},
          "ipRanges": {
            "items": [
              {
                "cidrIp": "0.0.0.0/0"
              }
            ]
          },
          "ipv6Ranges": {},
          "prefixListIds": {}
        }
      ]
    }
  },
  "responseElements": {
    "requestId": "90000000-0000-4000-8000-000001111010",
    "_return": true,
    "securityGroupRuleSet": {
      "items": [
        {
          "securityGroupRuleId": "sgr-0abcdef0123456789",
          "groupOwnerId": "555123456789",
          "groupId": "sg-0123456789abcdef0",
          "isEgress": false,
          "ipProtocol": "tcp",
          "fromPort": 22,
          "toPort": 22,
          "cidrIpv4": "0.0.0.0/0"
        }
      ]
    }
  },
  "requestID": "90000000-0000-4000-8000-000001111010",
  "eventID": "90000000-0000-4000-8000-000001111011",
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

- [AuthorizeSecurityGroupIngress API](https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_AuthorizeSecurityGroupIngress.html)
- [Security group rules](https://docs.aws.amazon.com/vpc/latest/userguide/security-group-rules.html)
- [Network ACL behavior](https://docs.aws.amazon.com/vpc/latest/userguide/vpc-network-acls.html)
- [CloudTrail logging](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/monitor-with-cloudtrail.html)
- [MITRE ATT&CK T1686.001](https://attack.mitre.org/techniques/T1686/001/)
