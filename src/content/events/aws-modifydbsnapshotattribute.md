---
title: ModifyDBSnapshotAttribute
description: "Changes sharing attributes of a manual RDS DB snapshot."
tactics:
  - exfiltration
techniques:
  - T1537
csp: AWS
service: AWS - RDS
tags: ["AWS", "RDS"]
reviewNote: "Full audit reviewed: November 27, 2026 (AWS docs & MITRE ATT&CK v19.1). Sample is synthetic; not lab-captured."
---

### Event

Modifies attributes of a manual DB snapshot. The `restore` attribute adds or removes authorized AWS accounts; `all` makes an eligible unencrypted snapshot public. Encrypted snapshots cannot be made public and require compatible customer-managed KMS key access. A shared encrypted snapshot must be copied before restoration; it cannot be restored directly.

### Security Context

Unauthorized sharing can support Transfer Data to Cloud Account (T1537). Approved cross-account sharing is common; changing permissions does not prove the recipient copied or read data. Snapshot contents and ownership require evidence beyond names.

### Log Source

AWS CloudTrail management event with `eventSource: rds.amazonaws.com` and `eventName: ModifyDBSnapshotAttribute`. Check `errorCode`, `errorMessage`, and resulting snapshot attribute state.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `requestParameters.dBSnapshotIdentifier` | Manual snapshot whose sharing permissions changed. |
| `requestParameters.attributeName`, `requestParameters.valuesToAdd`, `requestParameters.valuesToRemove` | Attribute (`restore`) and accounts added or removed (or `all` for public). |
| `responseElements.dBSnapshotAttributes` | Resulting snapshot sharing attributes returned by RDS. |
| `userIdentity`, `sourceIPAddress`, `userAgent` | Caller and supporting context; not proof of malicious intent. |
| `eventTime`, `awsRegion`, `recipientAccountId`, `requestID`, `eventID` | Timeline, RDS Region, account, and correlation identifiers. |
| `errorCode`, `errorMessage` | Distinguish rejected sharing attempts from applied permission updates. |

### What to Investigate

1. Confirm the operation outcome and compare caller, target snapshot, and timing with the approved workflow. Review failed attempts separately.
2. Recover previous attributes and verify added recipient account IDs or `all` public access against approval.
3. Check encryption and KMS key policies. Snapshots using the default AWS managed RDS key cannot be shared; encrypted cross-account use requires a customer-managed KMS key and copy-before-restore.
4. Correlate preceding [CreateDBSnapshot](/events/aws-createdbsnapshot/) and recipient copy or [RestoreDBInstanceFromDBSnapshot](/events/aws-restoredbinstancefromdbsnapshot/) activity.

### Sample Event

**Synthetic scenario.** Draco adds external account `555666661337` to `restore` permissions on a manual RDS snapshot using a long-term IAM user access key. This does not show a completed copy or restore, and the snapshot's encryption settings are not supplied. Exact CloudTrail field presence and RDS response casing remain unverified against a captured event.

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
  "eventTime": "2026-04-15T22:33:18Z",
  "eventSource": "rds.amazonaws.com",
  "eventName": "ModifyDBSnapshotAttribute",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "203.0.113.66",
  "userAgent": "aws-cli/2.15.30 Python/3.11.8 Linux/6.1.0-18-cloud-amd64 exe/x86_64.ubuntu.22 prompt/off command/rds.modify-db-snapshot-attribute",
  "requestParameters": {
    "dBSnapshotIdentifier": "bowtruckle-prod-db-exfil-2026-04-15",
    "attributeName": "restore",
    "valuesToAdd": [
      "555666661337"
    ]
  },
  "responseElements": {
    "dBSnapshotIdentifier": "bowtruckle-prod-db-exfil-2026-04-15",
    "dBSnapshotAttributes": [
      {
        "attributeName": "restore",
        "attributeValues": [
          "555666661337"
        ]
      }
    ]
  },
  "requestID": "90000000-0000-4000-8000-000101010010",
  "eventID": "90000000-0000-4000-8000-000101010011",
  "readOnly": false,
  "eventType": "AwsApiCall",
  "managementEvent": true,
  "recipientAccountId": "555123456789",
  "eventCategory": "Management",
  "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "rds.us-east-1.amazonaws.com"
  }
}
```

### Sources

- [ModifyDBSnapshotAttribute API](https://docs.aws.amazon.com/AmazonRDS/latest/APIReference/API_ModifyDBSnapshotAttribute.html)
- [Sharing a DB snapshot](https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/USER_ShareSnapshot.html)
- [RDS CloudTrail logging](https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/logging-using-cloudtrail.html)
- [MITRE ATT&CK T1537](https://attack.mitre.org/techniques/T1537/)
