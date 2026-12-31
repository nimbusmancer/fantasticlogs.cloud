---
title: DisableKey
description: "Disables a KMS key for cryptographic operations until re-enabled."
tactics:
  - impact
techniques:
  - T1486
  - T1490
csp: AWS
service: AWS - KMS
tags: ["AWS", "KMS"]
reviewNote: "Full audit reviewed: December 31, 2026 (AWS docs & MITRE ATT&CK v19.1). Sample is synthetic; not lab-captured."
---

### Event

Changes an eligible KMS key to `Disabled`. This is a KMS key, not a plaintext data key. It does not erase ciphertext or key material and can be reversed with `EnableKey`. Management operations remain possible; service behavior and cached data keys affect when workloads experience failures. Multi-Region related keys have independent enabled states.

### Security Context

Unauthorized disablement withholds decryption access to KMS-encrypted datasets (`T1486` — Data Encrypted for Impact) and KMS-encrypted backups or snapshots (`T1490` — Inhibit System Recovery), disrupting dependent workloads until the key is re-enabled. Incident containment and key administration also disable keys. Do not promise immediate universal data inaccessibility or one error type across all services.

### Log Source

CloudTrail management event with `eventSource: kms.amazonaws.com` and `eventName: DisableKey`. Although the raw KMS `DisableKey` HTTP response has no body, CloudTrail records the resolved key ARN in `responseElements.keyId` (as well as `resources`). Verify that `kms.amazonaws.com` is **not** excluded via your trail's `excludeManagementEventSources` setting (a CloudTrail Console toggle that drops all KMS management events—including destructive write events like `DisableKey`, not only cryptographic read calls). Check `errorCode`, `errorMessage`, and resulting key state.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `requestParameters.keyId`, `responseElements.keyId`, `resources` | Requested key identifier and resolved KMS key ARN, account, and Region. |
| `userIdentity`, `sourceIPAddress`, `userAgent` | Caller attribution and supporting client context. |
| `eventTime`, `awsRegion`, `recipientAccountId`, `requestID`, `eventID` | Timeline, KMS Region, account, and correlation identifiers. |
| `errorCode`, `errorMessage` | Distinguish rejected attempts from successful disablement. |

### What to Investigate

1. Confirm the recorded outcome and compare caller, target, and timing with the approved workflow.
2. Verify the resulting key state and authorized maintenance or containment context.
3. Inventory real key dependencies, cached data-key access, and related multi-Region keys; inspect observed service failures rather than inferring them.
4. Correlate later `EnableKey`, [PutKeyPolicy](/events/aws-putkeypolicy/), or [ScheduleKeyDeletion](/events/aws-schedulekeydeletion/) calls and assess recoverability separately from disabling.

### Sample Event

**Synthetic scenario.** Draco disables a fictional KMS key using a long-term IAM user access key. The sample does not establish all dependent resources or instantaneous failures across S3, EBS, and RDS. Exact CloudTrail field presence remains unverified against a captured event.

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
  "eventTime": "2026-04-15T20:31:18Z",
  "eventSource": "kms.amazonaws.com",
  "eventName": "DisableKey",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "203.0.113.66",
  "userAgent": "aws-cli/2.15.30 Python/3.11.8 Linux/6.1.0-18-cloud-amd64 exe/x86_64.ubuntu.22 prompt/off command/kms.disable-key",
  "requestParameters": {
    "keyId": "60000000-0000-4000-8000-000000000001"
  },
  "responseElements": {
    "keyId": "arn:aws:kms:us-east-1:555123456789:key/60000000-0000-4000-8000-000000000001"
  },
  "requestID": "90000000-0000-4000-8000-000100110000",
  "eventID": "90000000-0000-4000-8000-000100110001",
  "readOnly": false,
  "resources": [
    {
      "accountId": "555123456789",
      "type": "AWS::KMS::Key",
      "ARN": "arn:aws:kms:us-east-1:555123456789:key/60000000-0000-4000-8000-000000000001"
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

- [DisableKey API](https://docs.aws.amazon.com/kms/latest/APIReference/API_DisableKey.html)
- [Enabling and disabling KMS keys](https://docs.aws.amazon.com/kms/latest/developerguide/enabling-keys.html)
- [KMS key states](https://docs.aws.amazon.com/kms/latest/developerguide/key-state.html)
- [KMS CloudTrail logging](https://docs.aws.amazon.com/kms/latest/developerguide/logging-using-cloudtrail.html)
- [MITRE ATT&CK T1486](https://attack.mitre.org/techniques/T1486/)
- [MITRE ATT&CK T1490](https://attack.mitre.org/techniques/T1490/)
