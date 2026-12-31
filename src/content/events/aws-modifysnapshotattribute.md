---
title: ModifySnapshotAttribute
description: "Changes EBS snapshot attributes, including volume-creation permissions."
tactics:
  - exfiltration
techniques:
  - T1537
csp: AWS
service: AWS - EC2
tags: ["AWS", "EC2"]
reviewNote: "Full audit reviewed: December 31, 2026 (AWS docs & MITRE ATT&CK v19.1). Sample is synthetic; attributeType casing requires lab capture."
---

### Event

Adds or removes `createVolumePermission` (or modifies `productCodes`, the only two attributes supported by `ModifySnapshotAttribute`). Inspect the attribute and direction of change. Sharing authorizes use of a snapshot; it does not itself copy, mount, or read its contents. Encrypted snapshots cannot be made public, and snapshots encrypted with the default AWS managed EBS key cannot be shared. Customer-managed-key sharing also requires suitable KMS access.

### Security Context

Unauthorized external sharing can support Transfer Data to Cloud Account (T1537), while approved migration and recovery use the same API. A removed `createVolumePermission` or `productCodes` update is not an exfiltration grant. Recipient ownership, encryption, and actual use determine the security outcome.

### Log Source

AWS CloudTrail management event with `eventSource: ec2.amazonaws.com` and `eventName: ModifySnapshotAttribute`. Check `errorCode`, `errorMessage`, and resulting snapshot permissions.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `requestParameters.snapshotId` | Target EBS snapshot; check owner, source volume, encryption, and sensitivity. |
| `requestParameters.attributeType`, `requestParameters.createVolumePermission` | Attribute modified and added/removed account IDs or public `all` group; exact casing requires lab capture. |
| `userIdentity`, `sourceIPAddress`, `userAgent` | Caller and supporting context; not proof of malicious intent. |
| `eventTime`, `awsRegion`, `recipientAccountId`, `requestID`, `eventID` | Timeline, EC2 Region, account, and correlation identifiers. |
| `errorCode`, `errorMessage` | Distinguish rejected permission changes from applied sharing grants. |

### What to Investigate

1. Confirm the operation outcome and compare caller, target snapshot, and timing with the approved workflow. Review failed attempts separately.
2. Compare permissions before and after the request, including public exposure and EBS snapshot block-public-access controls.
3. Verify recipient ownership and applicable customer-managed-key permissions. Do not assume a permission update alone enables decryption.
4. Correlate preceding [CreateSnapshot](/events/aws-createsnapshot/) and recipient copy or volume-creation evidence, including [SharedSnapshotCopyInitiated](/events/aws-sharedsnapshotcopyinitiated/) and [SharedSnapshotVolumeCreated](/events/aws-sharedsnapshotvolumecreated/).

### Sample Event

**Synthetic scenario.** Draco adds external account `555666661337` to a fictional EBS snapshot's volume-creation permissions using a long-term IAM user access key. The sample does not show encryption settings or any recipient copy, mount, or read. Exact CloudTrail field presence and `attributeType` casing remain unverified against a captured event.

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
  "eventTime": "2026-04-15T22:55:42Z",
  "eventSource": "ec2.amazonaws.com",
  "eventName": "ModifySnapshotAttribute",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "203.0.113.66",
  "userAgent": "aws-cli/2.15.30 Python/3.11.8 Linux/6.1.0-18-cloud-amd64 exe/x86_64.ubuntu.22 prompt/off command/ec2.modify-snapshot-attribute",
  "requestParameters": {
    "snapshotId": "snap-0fedcba9876543210",
    "attributeType": "CREATE_VOLUME_PERMISSION",
    "createVolumePermission": {
      "add": {
        "items": [
          {
            "userId": "555666661337"
          }
        ]
      }
    }
  },
  "responseElements": {
    "requestId": "90000000-0000-4000-8000-000101011000",
    "_return": true
  },
  "requestID": "90000000-0000-4000-8000-000101011000",
  "eventID": "90000000-0000-4000-8000-000101011001",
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

- [ModifySnapshotAttribute API](https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_ModifySnapshotAttribute.html)
- [Share an Amazon EBS snapshot](https://docs.aws.amazon.com/ebs/latest/userguide/ebs-modifying-snapshot-permissions.html)
- [EC2 CloudTrail logging](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/monitor-with-cloudtrail.html)
- [MITRE ATT&CK T1537](https://attack.mitre.org/techniques/T1537/)
