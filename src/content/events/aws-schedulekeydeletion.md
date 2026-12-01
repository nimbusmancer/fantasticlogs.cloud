---
title: ScheduleKeyDeletion
description: Schedules KMS key deletion and makes the pending key unavailable for cryptographic operations.
tactics:
  - impact
techniques:
  - T1485
  - T1490
csp: AWS
service: AWS - KMS
tags: ["AWS", "KMS"]
reviewNote: "Full audit reviewed: November 30, 2026 (AWS docs & MITRE ATT&CK v19.1). Sample is synthetic; deletionDate timestamp encoding requires lab capture."
---

### Event

Schedules deletion of a KMS key with a 7–30 day waiting period, defaulting to 30 days. A key in `PendingDeletion` immediately becomes unavailable for cryptographic operations, so disruption can precede permanent destruction. A multi-Region primary key with replicas enters `PendingReplicaDeletion`; its countdown starts only after the last replica is deleted.

### Security Context

Unauthorized key destruction renders KMS-encrypted data irrecoverable (`T1485`) and destroys decryption access to KMS-encrypted backups, snapshots, and recovery points (`T1490`, matching GCP `DestroyCryptoKeyVersion` and Azure `KeyVault/vaults/delete`). Approved key retirement is also legitimate. Assess key type, replicas, dependent ciphertext, and independent recoverable copies rather than claiming every encrypted record is immediately erased.

The mapping describes a possible adversarial sequence, not a verdict on every occurrence.

### Log Source

CloudTrail management event with `eventSource: kms.amazonaws.com` and `eventName: ScheduleKeyDeletion`. Check collection scope and retention before interpreting absent records — in particular, verify whether `kms.amazonaws.com` events were excluded from your trail's `excludeManagementEventSources` selector.

### Key Fields

| Field | Investigation use |
| --- | --- |
| `requestParameters.keyId`, `resources` | Target KMS key ID or ARN; identify actual dependent resources. |
| `requestParameters.pendingWindowInDays` | Requested waiting period (7–30 days; 7 is the shortest allowed). |
| `responseElements.keyState`, `responseElements.deletionDate` | Returned state (`PendingDeletion`) and scheduled deletion date; confirm with `DescribeKey`. |
| `userIdentity`, `eventTime`, `sourceIPAddress`, `userAgent` | Attribute the caller and correlate with approved work. |
| `recipientAccountId`, `awsRegion`, `requestID`, `eventID` | Account, KMS Region, and correlation identifiers. |
| `errorCode`, `errorMessage` | Check request failures and confirm resulting state; `null` response alone is not proof of success. |

### What to Investigate

1. Confirm approval, inspect errors, and verify key state with `DescribeKey`.
2. Identify key type, multi-Region replicas, affected services (S3, EBS, RDS, Secrets Manager, CloudTrail), and remaining usable copies of data.
3. For unauthorized scheduling, invoke `CancelKeyDeletion` before the waiting window expires. Note that `CancelKeyDeletion` leaves the key `Disabled`; `EnableKey` is a separate required step.
4. Correlate with [DisableKey](/events/aws-disablekey/) and [DeleteObjects](/events/aws-deleteobjects/), and verify dependent services recover after remediation.

### Sample Event

**Synthetic scenario.** Draco schedules a seven-day deletion window for a fictional single-Region KMS key using a long-term IAM user access key. The sample does not prove CloudTrail encryption usage or loss of every log copy. Exact CloudTrail `deletionDate` timestamp encoding remains unverified against a captured event.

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
  "eventTime": "2026-04-15T20:08:42Z",
  "eventSource": "kms.amazonaws.com",
  "eventName": "ScheduleKeyDeletion",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "203.0.113.66",
  "userAgent": "aws-cli/2.15.30 Python/3.11.8 Linux/6.1.0-18-cloud-amd64 exe/x86_64.ubuntu.22 prompt/off command/kms.schedule-key-deletion",
  "requestParameters": {
    "keyId": "arn:aws:kms:us-east-1:555123456789:key/60000000-0000-4000-8000-000000000010",
    "pendingWindowInDays": 7
  },
  "responseElements": {
    "keyId": "arn:aws:kms:us-east-1:555123456789:key/60000000-0000-4000-8000-000000000010",
    "deletionDate": "Apr 22, 2026 8:08:42 PM",
    "keyState": "PendingDeletion",
    "pendingWindowInDays": 7
  },
  "requestID": "90000000-0000-4000-8000-000110100100",
  "eventID": "90000000-0000-4000-8000-000110100101",
  "readOnly": false,
  "resources": [
    {
      "accountId": "555123456789",
      "type": "AWS::KMS::Key",
      "ARN": "arn:aws:kms:us-east-1:555123456789:key/60000000-0000-4000-8000-000000000010"
    }
  ],
  "eventType": "AwsApiCall",
  "managementEvent": true,
  "recipientAccountId": "555123456789",
  "eventCategory": "Management",
  "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "kms.us-east-1.amazonaws.com"
  }
}
```

### Sources

- [ScheduleKeyDeletion API](https://docs.aws.amazon.com/kms/latest/APIReference/API_ScheduleKeyDeletion.html)
- [CancelKeyDeletion API](https://docs.aws.amazon.com/kms/latest/APIReference/API_CancelKeyDeletion.html)
- [KMS CloudTrail logging](https://docs.aws.amazon.com/kms/latest/developerguide/logging-using-cloudtrail.html)
- [MITRE ATT&CK T1485](https://attack.mitre.org/techniques/T1485/)
- [MITRE ATT&CK T1490](https://attack.mitre.org/techniques/T1490/)
