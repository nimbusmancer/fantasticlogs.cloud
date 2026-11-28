---
title: DeleteNetworkAcl
description: Deletes a nondefault VPC network ACL that has no subnet associations.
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

Deletes a custom network ACL only when it is not associated with any subnets. The default ACL cannot be deleted. This operation does not leave a subnet without an ACL; examine earlier association changes to determine any change in active filtering.

### Security Context

An attacker may delete an unused former ACL after changing subnet protection, but routine cleanup is also common. Deletion of an unassociated ACL alone does not establish weaker filtering. The cloud-firewall mapping is contextual to the broader impairment sequence.

T1686.001 applies when the change deliberately impairs cloud firewall controls; the API name alone does not establish malicious intent.

### Log Source

CloudTrail management event with `eventSource: ec2.amazonaws.com` and `eventName: DeleteNetworkAcl`. Search regional Event history or retained management-event logs, accounting for collection scope and retention. For APIs supporting dry runs, `DryRunOperation` reports sufficient permissions without making the change.

### Key Fields

| Field | Investigation use |
| --- | --- |
| `requestParameters.networkAclId` | Deleted ACL; recover its former rules and associations. |
| `userIdentity`, `eventTime`, `sourceIPAddress`, `userAgent` | Attribute the request and compare with approved work. |
| `awsRegion`, `recipientAccountId`, `requestID`, `eventID` | Scope the account, regional context, and correlation identifiers. |
| `errorCode`, `errorMessage` | Distinguish rejection from an apparent completed request; verify actual state. |

### What to Investigate

1. Confirm approval and inspect errors or dry-run results; verify whether the ACL existed and was nondefault.
2. Recover previous subnet associations and look for `ReplaceNetworkAclAssociation` calls.
3. Compare the replacement ACL rules with the prior rules; determine when active protection actually changed.
4. Correlate with [DeleteNetworkAclEntry](/events/aws-deletenetworkaclentry/) and verify current subnet protection.

### Sample Event

**Synthetic scenario.** Draco deletes a fictional custom network ACL assumed to be unassociated using a long-term IAM user access key. This sample cannot show removal of a subnet's last ACL or prove traffic became allowed. No top-level error is shown; exact CloudTrail field presence and response nesting remain unverified against a captured event.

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
  "eventTime": "2026-04-15T19:27:48Z",
  "eventSource": "ec2.amazonaws.com",
  "eventName": "DeleteNetworkAcl",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "203.0.113.66",
  "userAgent": "aws-cli/2.15.30 Python/3.11.8 Linux/6.1.0-18-cloud-amd64 exe/x86_64.ubuntu.22 prompt/off command/ec2.delete-network-acl",
  "requestParameters": {
    "networkAclId": "acl-0abcdef0123456789"
  },
  "responseElements": {
    "requestId": "90000000-0000-4000-8000-000011110000",
    "_return": true
  },
  "requestID": "90000000-0000-4000-8000-000011110000",
  "eventID": "90000000-0000-4000-8000-000011110001",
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

- [DeleteNetworkAcl API](https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_DeleteNetworkAcl.html)
- [Network ACL behavior](https://docs.aws.amazon.com/vpc/latest/userguide/vpc-network-acls.html)
- [EC2 CloudTrail logging](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/monitor-with-cloudtrail.html)
- [MITRE ATT&CK T1686.001](https://attack.mitre.org/techniques/T1686/001/)
