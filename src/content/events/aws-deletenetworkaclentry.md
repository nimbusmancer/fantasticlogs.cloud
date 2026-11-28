---
title: DeleteNetworkAclEntry
description: Deletes a numbered inbound or outbound rule from a VPC network ACL.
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

Removes a numbered inbound or outbound rule from a VPC network ACL. The request specifies only the ACL ID, rule number, and direction—not the removed rule's action, protocol, or CIDR.

### Security Context

Unauthorized deletion of a `deny` entry can weaken cloud firewall controls (`T1686.001`), while deleting an `allow` can disrupt connectivity. Approved rule cleanup produces the same event.

### Log Source

AWS CloudTrail management event (`readOnly: false`) with `eventSource: ec2.amazonaws.com` and `eventName: DeleteNetworkAclEntry`. Watch for `errorCode: DryRunOperation`.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `requestParameters.networkAclId` | Target NACL and its associated subnets. |
| `requestParameters.ruleNumber`, `requestParameters.egress` | Deleted rule number and direction (`false` = inbound, `true` = outbound). |
| `userIdentity`, `eventTime`, `sourceIPAddress`, `userAgent` | Caller and client context. |
| `awsRegion`, `recipientAccountId`, `eventID`, `requestID` | Region, account, and correlation identifiers. |
| `errorCode`, `errorMessage` | Separate denied or dry-run requests from completed deletions. |

### What to Investigate

1. Confirm approval and inspect errors or dry-run status.
2. Recover the deleted rule definition from AWS Config or IaC before concluding access widened.
3. Evaluate remaining ordered rules, reverse-direction rules, and associated subnets, correlating with [CreateNetworkAclEntry](/events/aws-createnetworkaclentry/) and [DeleteNetworkAcl](/events/aws-deletenetworkacl/).

### Sample Event

**Synthetic scenario.** An IAM user (`draco`) deletes inbound rule `100` from `acl-0123456789abcdef0`. The prior rule definition is not logged in this record. Exact CloudTrail serialization has not been verified against a lab capture.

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
  "eventTime": "2026-04-15T19:25:11Z",
  "eventSource": "ec2.amazonaws.com",
  "eventName": "DeleteNetworkAclEntry",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "203.0.113.66",
  "userAgent": "aws-cli/2.15.30 Python/3.11.8 Linux/6.1.0-18-cloud-amd64 exe/x86_64.ubuntu.22 prompt/off command/ec2.delete-network-acl-entry",
  "requestParameters": {
    "networkAclId": "acl-0123456789abcdef0",
    "ruleNumber": 100,
    "egress": false
  },
  "responseElements": {
    "requestId": "90000000-0000-4000-8000-000011101110",
    "_return": true
  },
  "requestID": "90000000-0000-4000-8000-000011101110",
  "eventID": "90000000-0000-4000-8000-000011101111",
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

- [DeleteNetworkAclEntry API](https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_DeleteNetworkAclEntry.html)
- [Network ACL behavior](https://docs.aws.amazon.com/vpc/latest/userguide/vpc-network-acls.html)
- [CloudTrail logging](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/monitor-with-cloudtrail.html)
- [MITRE ATT&CK T1686.001](https://attack.mitre.org/techniques/T1686/001/)
