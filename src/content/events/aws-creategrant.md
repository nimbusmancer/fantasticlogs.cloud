---
title: CreateGrant
description: "Adds a programmatic AWS KMS grant authorizing a principal to perform specified cryptographic or grant operations on a KMS key."
tactics:
  - persistence
  - privilege-escalation
techniques:
  - T1098.003
csp: AWS
service: AWS - KMS
tags: ["AWS", "KMS"]
reviewNote: "Full audit reviewed: December 31, 2026 (AWS docs & MITRE ATT&CK v19.1). Sample is synthetic; not lab-captured."
---

### Event

Creates a KMS grant authorizing a `granteePrincipal` (including a principal in an external AWS account) to perform designated `operations` (such as `Decrypt`, `Encrypt`, `GenerateDataKey`, `ReEncryptFrom`, or `CreateGrant`) on a KMS key without modifying the visible KMS key policy. Grants are evaluated alongside key policies and IAM policies and persist until explicitly revoked (`RevokeGrant`) or retired (`RetireGrant`).

### Security Context

Because security teams often monitor `PutKeyPolicy` while overlooking KMS grants, an attacker with `kms:CreateGrant` can silently delegate cross-account decryption access to an external account (for example, to decrypt shared EBS/RDS snapshots or S3 objects) without altering the KMS key policy (T1098.003 — Additional Cloud Roles). AWS services such as Auto Scaling, EBS, RDS, and EMR also call `CreateGrant` routinely (often via `kms:GrantIsForAWSResource` conditions), so focus detections on external-account `granteePrincipal` ARNs, non-service IAM callers, and grants containing `Decrypt` or `CreateGrant`.

### Log Source

AWS CloudTrail management event with `eventSource: kms.amazonaws.com` and `eventName: CreateGrant`. Check `errorCode`, `errorMessage`, `requestParameters.granteePrincipal`, `requestParameters.operations`, and whether `kms.amazonaws.com` is excluded from your trail's `excludeManagementEventSources`.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `requestParameters.keyId`, `resources` | Target KMS key ARN and owner account. |
| `requestParameters.granteePrincipal`, `requestParameters.retiringPrincipal` | Principal granted key usage (watch external AWS account IDs) and optional principal allowed to retire the grant. |
| `requestParameters.operations`, `requestParameters.constraints` | Permitted cryptographic actions (`Decrypt`, `GenerateDataKey`, `CreateGrant`) and encryption-context constraints (absence means unrestricted decryption). |
| `responseElements.grantId`, `responseElements.keyId` | Unique grant identifier needed to audit (`ListGrants`) or revoke (`RevokeGrant`) the grant, plus the resolved KMS key ARN injected by KMS into `responseElements.keyId`. |
| `userIdentity`, `sourceIPAddress`, `userAgent` | Caller attribution; distinguish AWS service-linked roles from interactive IAM principals. |
| `eventTime`, `awsRegion`, `recipientAccountId`, `requestID`, `eventID` | Timeline, KMS Region, account, and correlation identifiers. |
| `errorCode`, `errorMessage` | Distinguish `AccessDeniedException` (e.g., `kms:GrantIsForAWSResource` enforcement) from active grants. |

### What to Investigate

1. Check whether `requestParameters.granteePrincipal` belongs to an external AWS account or an unexpected internal role, and whether `constraints` (encryption context) are empty.
2. Correlate nearby [ModifySnapshotAttribute](/events/aws-modifysnapshotattribute/), [ModifyDBSnapshotAttribute](/events/aws-modifydbsnapshotattribute/), [PutBucketPolicy](/events/aws-putbucketpolicy/), or [PutKeyPolicy](/events/aws-putkeypolicy/) calls for cross-account encrypted data exfiltration.
3. Audit all active grants on the key via `ListGrants` and revoke unauthorized grants immediately using `RevokeGrant` with `responseElements.grantId`.
4. Correlate subsequent `kms:Decrypt` / `GenerateDataKey` usage by the grantee principal (note that both are `readOnly: true` Management Events dropped by `WriteOnly` CloudTrail trails, even when `kms.amazonaws.com` is not in `excludeManagementEventSources`).

### Sample Event

**Synthetic scenario.** Draco creates an unconstrained KMS grant giving external account `555666661337` `Decrypt` and `DescribeKey` rights on KMS key `60000000-0000-4000-8000-000000000001` using a long-term IAM user access key. CloudTrail omits `grantToken` from `responseElements`. Exact CloudTrail field presence remains unverified against a captured event.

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
  "eventTime": "2026-04-16T00:13:07Z",
  "eventSource": "kms.amazonaws.com",
  "eventName": "CreateGrant",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "203.0.113.66",
  "userAgent": "aws-cli/2.15.30 Python/3.11.8 Linux/6.1.0-18-cloud-amd64 exe/x86_64.ubuntu.22 prompt/off command/kms.create-grant",
  "requestParameters": {
    "keyId": "60000000-0000-4000-8000-000000000001",
    "granteePrincipal": "arn:aws:iam::555666661337:root",
    "operations": [
      "Decrypt",
      "DescribeKey"
    ]
  },
  "responseElements": {
    "grantId": "a1b2c3d4e5f60718293a4b5c6d7e8f90123456789abcdef0123456789abcdef0",
    "keyId": "arn:aws:kms:us-east-1:555123456789:key/60000000-0000-4000-8000-000000000001"
  },
  "requestID": "90000000-0000-4000-8000-000200000280",
  "eventID": "90000000-0000-4000-8000-000200000281",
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

- [CreateGrant API](https://docs.aws.amazon.com/kms/latest/APIReference/API_CreateGrant.html)
- [Grants in AWS KMS](https://docs.aws.amazon.com/kms/latest/developerguide/grants.html)
- [KMS CloudTrail logging](https://docs.aws.amazon.com/kms/latest/developerguide/logging-using-cloudtrail.html)
- [MITRE ATT&CK T1098.003](https://attack.mitre.org/techniques/T1098/003/)
