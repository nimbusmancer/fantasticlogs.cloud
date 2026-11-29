---
title: ModifyDBClusterSnapshotAttribute
description: "Shares an Amazon Aurora DB cluster snapshot with external AWS accounts or makes an unencrypted cluster snapshot public."
tactics:
  - exfiltration
  - collection
techniques:
  - T1537
  - T1530
csp: AWS
service: AWS - RDS
tags: ["AWS", "RDS", "Aurora", "Exfiltration"]
reviewNote: "Full audit reviewed: November 29, 2026 (AWS docs & MITRE ATT&CK v19.1). Sample is synthetic; not lab-captured."
---

### Event

Modifies access attributes (`attributeName: "restore"`) on a manual Amazon Aurora DB cluster snapshot (`dBClusterSnapshotIdentifier`), adding one or more external AWS account IDs—or `"all"` (public access for unencrypted snapshots)—to `valuesToAdd`. Once shared, the recipient AWS account can copy and restore the entire Aurora cluster inside its own environment with zero VPC network egress from the victim account.

### Security Context

Sharing an Aurora cluster snapshot to an unauthorized external AWS account or `"all"` is a direct cloud-to-cloud database exfiltration mechanism (`T1537`, `T1530`), matching `ModifyDBSnapshotAttribute` for standalone RDS instances. If the snapshot is encrypted with a customer-managed KMS key, the attacker must also grant the external account `kms:CreateGrant` / `kms:Decrypt` on that key (`PutKeyPolicy` or `CreateGrant`). Legitimate cross-account DR replication or staging-environment refreshes may share cluster snapshots to known internal AWS Organization accounts, so alert immediately on `"all"` or any destination account ID outside your AWS Organization.

### Log Source

AWS CloudTrail management event (`managementEvent: true`) with `eventSource: rds.amazonaws.com` and `eventName: ModifyDBClusterSnapshotAttribute`. Inspect `requestParameters.valuesToAdd`, `requestParameters.attributeName`, and `requestParameters.dBClusterSnapshotIdentifier`.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `requestParameters.dBClusterSnapshotIdentifier` | Aurora cluster snapshot being shared externally. |
| `requestParameters.attributeName` | Access attribute modified (`restore` controls which external accounts can restore/copy the snapshot). |
| `requestParameters.valuesToAdd` | External 12-digit AWS account IDs or `"all"` (public!) granted restore access. |
| `userIdentity.arn` | Principal authorizing the external share; verify change approval immediately. |
| `sourceIPAddress` | Client IP issuing the share request; correlate with `userAgent`. |
| `recipientAccountId` | Victim AWS account owning the cluster snapshot. |

### What to Investigate

1. Check every entry in `requestParameters.valuesToAdd`: treat `"all"` or any AWS account ID outside your AWS Organization as an active data-exfiltration incident.
2. Trace the snapshot backwards to [CreateDBClusterSnapshot](/events/aws-createdbclustersnapshot/) (and compare with standalone [ModifyDBSnapshotAttribute](/events/aws-modifydbsnapshotattribute/)) to identify the exact production Aurora cluster exposed.
3. Check for companion KMS key sharing ([PutKeyPolicy](/events/aws-putkeypolicy/) or [CreateGrant](/events/aws-creategrant/)) if the snapshot was encrypted, and check whether the attacker subsequently revoked the share (`valuesToRemove`) or deleted the snapshot (`DeleteDBClusterSnapshot`) to erase evidence.
4. Immediately remove unauthorized `valuesToAdd` (`ModifyDBClusterSnapshotAttribute` with `valuesToRemove`), revoke external KMS grants, and assume data compromise if the share remained open long enough for a cross-account copy.

### Sample Event

**Synthetic scenario.** Draco shares the manual Aurora cluster snapshot `snap-aurora-prod-export` with an external AWS account (`999888777666`) using an IAM user access key. Exact CloudTrail `responseElements` serialization remains unverified against a live lab capture.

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
  "eventTime": "2026-04-15T20:22:15Z",
  "eventSource": "rds.amazonaws.com",
  "eventName": "ModifyDBClusterSnapshotAttribute",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "203.0.113.66",
  "userAgent": "aws-cli/2.15.30 Python/3.11.8 Linux/6.1.0-18-cloud-amd64 exe/x86_64.ubuntu.22 prompt/off command/rds.modify-db-cluster-snapshot-attribute",
  "requestParameters": {
    "dBClusterSnapshotIdentifier": "snap-aurora-prod-export",
    "attributeName": "restore",
    "valuesToAdd": [
      "999888777666"
    ]
  },
  "responseElements": {
    "dBClusterSnapshotAttributesResult": {
      "dBClusterSnapshotIdentifier": "snap-aurora-prod-export",
      "dBClusterSnapshotAttributes": [
        {
          "attributeName": "restore",
          "attributeValues": [
            "999888777666"
          ]
        }
      ]
    }
  },
  "requestID": "90000000-0000-4000-8000-000300000021",
  "eventID": "90000000-0000-4000-8000-000300000022",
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

- [Amazon RDS API: ModifyDBClusterSnapshotAttribute](https://docs.aws.amazon.com/AmazonRDS/latest/APIReference/API_ModifyDBClusterSnapshotAttribute.html)
- [Sharing an Amazon Aurora DB cluster snapshot](https://docs.aws.amazon.com/AmazonRDS/latest/AuroraUserGuide/USER_ShareSnapshot.html)
- [MITRE ATT&CK T1537](https://attack.mitre.org/techniques/T1537/)
- [MITRE ATT&CK T1530](https://attack.mitre.org/techniques/T1530/)
