---
title: PutKeyPolicy
description: "Replaces the policy on a KMS key."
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

Replaces the named KMS key policy (normally `default`). It can broaden or restrict access, or remove key administrators. Cross-account use requires both key-policy authorization and external IAM authorization and is supported only for designated KMS operations; `kms:*` does not enable every administrative operation across accounts. The `bypassPolicyLockoutSafetyCheck` parameter addresses future policy administration lockout, not least privilege.

### Security Context

Unauthorized key-policy changes can manipulate access for persistence or privilege escalation (contextual `T1098.003`, Additional Cloud Roles — parity with Azure Key Vault access policies and GCP Cloud KMS `SetIamPolicy`), while approved key administration is routine. Account-principal delegation does not give everyone in an external account automatic decryption rights. KMS authorization alone does not supply ciphertext, grant access to S3/EBS/RDS storage, or satisfy encryption-context conditions.

### Log Source

CloudTrail management event with `eventSource: kms.amazonaws.com` and `eventName: PutKeyPolicy`. Check `errorCode`, `errorMessage`, resulting key policy state (`responseElements: null` does not by itself indicate failure), and whether `kms.amazonaws.com` is excluded via your trail's `excludeManagementEventSources`.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `requestParameters.keyId`, `requestParameters.policyName`, `resources` | Target KMS key ARN and policy name (`default`). |
| `requestParameters.policy` | Full replacement JSON policy document; parse embedded statements and compare with prior state. |
| `requestParameters.bypassPolicyLockoutSafetyCheck` | Whether the key-administrator lockout safety check was bypassed. |
| `userIdentity`, `sourceIPAddress`, `userAgent` | Caller attribution and supporting client context. |
| `eventTime`, `awsRegion`, `recipientAccountId`, `requestID`, `eventID` | Timeline, KMS Region, account, and correlation identifiers. |
| `errorCode`, `errorMessage` | Distinguish `MalformedPolicyDocumentException` or access denials from applied changes. |

### What to Investigate

1. Confirm the recorded outcome and compare caller, target key, and timing with the approved workflow.
2. Compare prior and new statements, including added external accounts, removed key administrators, conditions, and explicit denies.
3. Check external identities' IAM authorization, grants (`CreateGrant`), key state, and access to encrypted data (S3 buckets, EBS snapshots, RDS snapshots, Secrets Manager).
4. Correlate cryptographic operations (`Decrypt`, `GenerateDataKey`), [ModifySnapshotAttribute](/events/aws-modifysnapshotattribute/), and [GetObject](/events/aws-getobject/) where appropriate—noting that KMS `Decrypt` and `GenerateDataKey` are `readOnly: true` Management Events dropped by `WriteOnly` CloudTrail trails (even when `kms.amazonaws.com` is not excluded via `excludeManagementEventSources`), and S3 `GetObject` is an opt-in Data Event absent from management-only trails. A policy update alone is not data extraction.

### Sample Event

**Synthetic scenario.** Draco updates the `default` key policy to delegate `kms:*` to external account `555666661337` while retaining the owner-account statement, using a long-term IAM user access key. It does not show external IAM delegation, ciphertext access, or successful decryption. Exact CloudTrail field presence remains unverified against a captured event.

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
  "eventTime": "2026-04-16T00:11:53Z",
  "eventSource": "kms.amazonaws.com",
  "eventName": "PutKeyPolicy",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "203.0.113.66",
  "userAgent": "aws-cli/2.15.30 Python/3.11.8 Linux/6.1.0-18-cloud-amd64 exe/x86_64.ubuntu.22 prompt/off command/kms.put-key-policy",
  "requestParameters": {
    "keyId": "60000000-0000-4000-8000-000000000001",
    "policyName": "default",
    "policy": "{\n  \"Version\" : \"2012-10-17\",\n  \"Id\" : \"key-default-1\",\n  \"Statement\" : [ {\n    \"Sid\" : \"Enable IAM User Permissions\",\n    \"Effect\" : \"Allow\",\n    \"Principal\" : {\n      \"AWS\" : \"arn:aws:iam::555123456789:root\"\n    },\n    \"Action\" : \"kms:*\",\n    \"Resource\" : \"*\"\n  }, {\n    \"Sid\" : \"AllowExternalAccess\",\n    \"Effect\" : \"Allow\",\n    \"Principal\" : {\n      \"AWS\" : \"arn:aws:iam::555666661337:root\"\n    },\n    \"Action\" : \"kms:*\",\n    \"Resource\" : \"*\"\n  } ]\n}",
    "bypassPolicyLockoutSafetyCheck": false
  },
  "responseElements": null,
  "requestID": "90000000-0000-4000-8000-000101110000",
  "eventID": "90000000-0000-4000-8000-000101110001",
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

- [PutKeyPolicy API](https://docs.aws.amazon.com/kms/latest/APIReference/API_PutKeyPolicy.html)
- [Allowing users in other accounts to use a KMS key](https://docs.aws.amazon.com/kms/latest/developerguide/key-policy-modifying-external-accounts.html)
- [KMS CloudTrail logging](https://docs.aws.amazon.com/kms/latest/developerguide/logging-using-cloudtrail.html)
- [MITRE ATT&CK T1098.003](https://attack.mitre.org/techniques/T1098/003/)
