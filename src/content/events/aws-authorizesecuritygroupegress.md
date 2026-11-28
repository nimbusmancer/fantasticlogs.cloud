---
title: AuthorizeSecurityGroupEgress
description: Adds outbound allow rules to an EC2 security group.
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

Adds outbound security-group rules for specified destinations, protocols, and ports. Determine the effect from the combined rules on affected network interfaces and the rest of the network path.

### Security Context

Unauthorized expansion may prepare a path for outbound activity, while approved service connectivity is routine. A security-group allow rule does not override network ACLs or routing. This event does not show a data transfer or establish which protocol carried one.

`T1686.001` applies when the change deliberately impairs cloud firewall controls; the API name alone does not establish malicious intent.

### Log Source

AWS CloudTrail management event (`readOnly: false`) with `eventSource: ec2.amazonaws.com` and `eventName: AuthorizeSecurityGroupEgress`. Search regional Event history or retained management-event logs, accounting for collection scope and retention. For APIs supporting dry runs, `errorCode: DryRunOperation` reports sufficient permissions without making the change.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `requestParameters.groupId` | Changed security group ID. |
| `requestParameters.ipPermissions` | Destination ranges or references, protocols, and ports. |
| `responseElements.securityGroupRuleSet` | Created rule IDs (`sgr-*`) and configuration, when present. |
| `userIdentity`, `eventTime`, `sourceIPAddress`, `userAgent` | Attribute the request and compare with approved work. |
| `awsRegion`, `recipientAccountId`, `eventID`, `requestID` | Scope the account, Region, and correlation identifiers. |
| `errorCode`, `errorMessage` | Distinguish rejection or dry-run checks from a completed change. |

### What to Investigate

1. Confirm approval and inspect errors or dry-run status before treating the request as a change.
2. Compare previous and current rules, including other security groups on affected interfaces; assess whether the new rule expands effective access.
3. Check routes, network ACLs, and destination controls for the actual outbound path.
4. Correlate with [AuthorizeSecurityGroupIngress](/events/aws-authorizesecuritygroupingress/) and VPC Flow Logs or host telemetry before concluding data left the environment.

### Sample Event

**Synthetic scenario.** An IAM user (`draco`) adds outbound TCP 443 to `0.0.0.0/0` on `sg-0123456789abcdef0`. Prior restrictive rules, network ACLs, and actual egress traffic are not shown here. Exact CloudTrail serialization has not been verified against a lab capture.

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
  "eventTime": "2026-04-15T21:14:08Z",
  "eventSource": "ec2.amazonaws.com",
  "eventName": "AuthorizeSecurityGroupEgress",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "203.0.113.66",
  "userAgent": "aws-cli/2.15.30 Python/3.11.8 Linux/6.1.0-18-cloud-amd64 exe/x86_64.ubuntu.22 prompt/off command/ec2.authorize-security-group-egress",
  "requestParameters": {
    "groupId": "sg-0123456789abcdef0",
    "ipPermissions": {
      "items": [
        {
          "ipProtocol": "tcp",
          "fromPort": 443,
          "toPort": 443,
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
    "requestId": "90000000-0000-4000-8000-000001111000",
    "_return": true,
    "securityGroupRuleSet": {
      "items": [
        {
          "securityGroupRuleId": "sgr-0123456789abcdef0",
          "groupOwnerId": "555123456789",
          "groupId": "sg-0123456789abcdef0",
          "isEgress": true,
          "ipProtocol": "tcp",
          "fromPort": 443,
          "toPort": 443,
          "cidrIpv4": "0.0.0.0/0"
        }
      ]
    }
  },
  "requestID": "90000000-0000-4000-8000-000001111000",
  "eventID": "90000000-0000-4000-8000-000001111001",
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

- [AuthorizeSecurityGroupEgress API](https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_AuthorizeSecurityGroupEgress.html)
- [Security group rules](https://docs.aws.amazon.com/vpc/latest/userguide/security-group-rules.html)
- [Network ACL behavior](https://docs.aws.amazon.com/vpc/latest/userguide/vpc-network-acls.html)
- [CloudTrail logging](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/monitor-with-cloudtrail.html)
- [MITRE ATT&CK T1686.001](https://attack.mitre.org/techniques/T1686/001/)
