---
title: PutObjectLegalHold
description: "Applies or removes an Amazon S3 Object Lock Legal Hold (ON/OFF) on a specific object version."
tactics:
  - impact
  - defense-impairment
techniques:
  - T1490
  - T1685
csp: AWS
service: AWS - S3
tags: ["AWS", "S3", "Object Lock", "Ransomware"]
reviewNote: "Full audit reviewed: November 29, 2026 (AWS docs & MITRE ATT&CK v19.1). Sample is synthetic; CloudTrail S3 Data Event LegalHold requestParameters serialization awaits lab capture."
---

### Event

Sets (`Status: ON`) or removes (`Status: OFF`) an Amazon S3 Object Lock **Legal Hold** on a versioned S3 object (`s3:PutObjectLegalHold`). While a Legal Hold is `ON`, the object version cannot be overwritten or deleted—regardless of whether its retention period has expired—until a principal holding `s3:PutObjectLegalHold` explicitly clears it to `OFF`.

### Security Context

Clearing Legal Holds (`LegalHold.Status: "OFF"`) in bursts across backup, forensic-evidence, or compliance archive buckets is a high-signal ransomware and anti-forensics preparation step (`T1490`, `T1685`). Because Legal Holds have no expiration date and cannot be bypassed via `BypassGovernanceRetention`, attackers targeting immutable S3 archives must first issue `PutObjectLegalHold` (`OFF`) before deleting versions with `DeleteObject`/`DeleteObjects`. Conversely, setting Legal Holds `ON` is standard for e-discovery/litigation holds, so alert specifically on `Status: OFF` events or bulk `PutObjectLegalHold` bursts from non-compliance principals.

### Log Source

AWS CloudTrail **Data Events** (`managementEvent: false`, `eventCategory: Data`) with `eventSource: s3.amazonaws.com` and `eventName: PutObjectLegalHold`. **Not enabled by default:** requires S3 Data Event logging configured on the bucket.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `eventName` | Identifies S3 Object Lock Legal Hold modification (`PutObjectLegalHold`). |
| `requestParameters.bucketName` | Target Object Lock bucket containing the protected object version. |
| `requestParameters.key` | Object key whose legal hold status was toggled (paired with `requestParameters.versionId`). |
| `requestParameters.LegalHold.Status` | `OFF` indicates removal of WORM deletion protection (critical alert); `ON` applies protection. |
| `userIdentity.arn` | Principal lifting the Legal Hold; verify against authorized legal/compliance roles. |
| `sourceIPAddress` | Client IP issuing the call; correlate with `userAgent`. |

### What to Investigate

1. Filter specifically for `requestParameters.LegalHold.Status == "OFF"` and count distinct object keys affected across the bucket.
2. Correlate immediately with [PutObjectLockRetention](/events/aws-putobjectlockretention/), [DeleteObject](/events/aws-deleteobject/), [DeleteObjects](/events/aws-deleteobjects/), and [DeleteRecoveryPoint](/events/aws-deleterecoverypoint/) for an active backup-destruction campaign.
3. Inspect IAM policies granting `s3:PutObjectLegalHold` and confirm whether SCPs or bucket policies restrict who can clear legal holds on archive buckets.
4. Immediately re-enable `LegalHold: ON` on affected objects and preserve surviving versions or cross-account replicas.

### Sample Event

**Synthetic scenario.** Draco clears the S3 Object Lock Legal Hold (`Status: OFF`) on a locked backup archive version in `prod-immutable-backups-555123456789` via AWS CLI. Exact CloudTrail S3 Data Event XML/JSON parameter formatting remains unverified against a live lab capture.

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
  "eventTime": "2026-04-15T20:40:45Z",
  "eventSource": "s3.amazonaws.com",
  "eventName": "PutObjectLegalHold",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "203.0.113.66",
  "userAgent": "aws-cli/2.15.30 Python/3.11.8 Linux/6.1.0-18-cloud-amd64 exe/x86_64.ubuntu.22 prompt/off command/s3api.put-object-legal-hold",
  "requestParameters": {
    "bucketName": "prod-immutable-backups-555123456789",
    "key": "backups/2026-04/ledger-full.tar.zst",
    "versionId": "3HL4kqtJlcpXroDTDmjxbZRoEXAMPLE1",
    "legal-hold": "",
    "Host": "prod-immutable-backups-555123456789.s3.us-east-1.amazonaws.com",
    "LegalHold": {
      "Status": "OFF"
    }
  },
  "responseElements": null,
  "additionalEventData": {
    "SignatureVersion": "SigV4",
    "CipherSuite": "TLS_AES_128_GCM_SHA256",
    "AuthenticationMethod": "AuthHeader",
    "x-amz-id-2": "ExampleS3Id2TokenForPutObjectLegalHold001="
  },
  "requestID": "90000000-0000-4000-8000-000300000081",
  "eventID": "90000000-0000-4000-8000-000300000082",
  "readOnly": false,
  "resources": [
    {
      "type": "AWS::S3::Object",
      "ARN": "arn:aws:s3:::prod-immutable-backups-555123456789/backups/2026-04/ledger-full.tar.zst"
    },
    {
      "accountId": "555123456789",
      "type": "AWS::S3::Bucket",
      "ARN": "arn:aws:s3:::prod-immutable-backups-555123456789"
    }
  ],
  "eventType": "AwsApiCall",
  "managementEvent": false,
  "recipientAccountId": "555123456789",
  "eventCategory": "Data",
  "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "prod-immutable-backups-555123456789.s3.us-east-1.amazonaws.com"
  }
}
```

### Sources

- [Amazon S3 API: PutObjectLegalHold](https://docs.aws.amazon.com/AmazonS3/latest/API/API_PutObjectLegalHold.html)
- [Managing S3 Object Lock legal holds](https://docs.aws.amazon.com/AmazonS3/latest/userguide/object-lock-managing.html)
- [MITRE ATT&CK T1490](https://attack.mitre.org/techniques/T1490/)
- [MITRE ATT&CK T1685](https://attack.mitre.org/techniques/T1685/)
