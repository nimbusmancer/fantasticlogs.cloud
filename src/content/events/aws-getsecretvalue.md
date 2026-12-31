---
title: GetSecretValue
description: "Retrieves the selected version of a Secrets Manager secret."
tactics:
  - credential-access
techniques:
  - T1555.006
csp: AWS
service: AWS - SecretsManager
tags: ["AWS", "SecretsManager"]
reviewNote: "Full audit reviewed: December 31, 2026 (AWS docs & MITRE ATT&CK v19.1). Sample is synthetic; not lab-captured."
---

### Event

Returns `SecretString` or `SecretBinary` for a selected secret version; `AWSCURRENT` is used if neither version selector is supplied. If both `versionId` and `versionStage` are specified they must refer to the same version. Access requires `secretsmanager:GetSecretValue` and, for a customer-managed KMS key, `kms:Decrypt` authorization.

### Security Context

Unauthorized retrieval of credentials maps to Cloud Secrets Management Stores (T1555.006). Applications routinely read secrets, so the event alone does not prove theft or discovery. Secret contents are excluded from CloudTrail; a name suggesting database access does not show the actual credential or prove a later database connection.

### Log Source

AWS CloudTrail read-only (`readOnly: true`) management event with `eventSource: secretsmanager.amazonaws.com` and `eventName: GetSecretValue`. Note that bulk `BatchGetSecretValue` calls also emit individual `GetSecretValue` CloudTrail entries for each retrieved secret. Write-only CloudTrail trails do not capture read-only management events; ensure Read or All management events are enabled on your trail or event data store. Check `errorCode` and `errorMessage`; `responseElements: null` is expected because CloudTrail omits secret values.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `requestParameters.secretId` | Target secret name or ARN; cross-account reads require an ARN. |
| `requestParameters.versionId`, `requestParameters.versionStage` | Selected secret version or staging label; correlate with rotation history. |
| `userIdentity`, `resources` | Caller attribution and resolved target secret ARN/account. |
| `eventTime`, `awsRegion`, `recipientAccountId`, `requestID`, `eventID` | Timeline, Secrets Manager Region, account, and correlation identifiers. |
| `sourceIPAddress`, `userAgent` | Supporting client context; compare against normal workload access patterns. |
| `errorCode`, `errorMessage` | Distinguish denied reads (`AccessDeniedException`) from completed retrievals. |

### What to Investigate

1. Confirm the outcome and compare the caller, target, timing, and request volume with expected application access patterns. Review failed attempts separately.
2. Check applicable secret resource policies and KMS key policies; for customer-managed KMS-encrypted secrets, correlate companion `kms.amazonaws.com` `Decrypt` CloudTrail events on `requestParameters.encryptionContext.SecretARN` and `SecretVersionId` (when Read management events are logged and KMS is not excluded). CloudTrail omits the secret value, so `responseElements: null` does not indicate failure.
3. Correlate nearby `ListSecrets` or [GetParameters](/events/aws-getparameters/) bursts by the same caller to distinguish targeted app reads from broad credential harvesting.
4. Correlate use of the underlying credential with downstream service authentication logs and trigger emergency rotation if unauthorized access is confirmed.

### Sample Event

**Synthetic scenario.** Draco requests `AWSCURRENT` for `bowtruckle/prod/db` using a long-term IAM user access key (`requestParameters.versionId` is omitted because this request selects by `versionStage`). This illustrates a read of a sensitive target, not proven exfiltration or a later database session. Exact CloudTrail field presence remains unverified against a captured event.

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
  "eventTime": "2026-04-15T21:54:46Z",
  "eventSource": "secretsmanager.amazonaws.com",
  "eventName": "GetSecretValue",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "203.0.113.66",
  "userAgent": "aws-cli/2.15.30 Python/3.11.8 Linux/6.1.0-18-cloud-amd64 exe/x86_64.ubuntu.22 prompt/off command/secretsmanager.get-secret-value",
  "requestParameters": {
    "secretId": "arn:aws:secretsmanager:us-east-1:555123456789:secret:bowtruckle/prod/db-AbCdEf",
    "versionStage": "AWSCURRENT"
  },
  "responseElements": null,
  "requestID": "90000000-0000-4000-8000-000101000100",
  "eventID": "90000000-0000-4000-8000-000101000101",
  "readOnly": true,
  "resources": [
    {
      "accountId": "555123456789",
      "type": "AWS::SecretsManager::Secret",
      "ARN": "arn:aws:secretsmanager:us-east-1:555123456789:secret:bowtruckle/prod/db-AbCdEf"
    }
  ],
  "eventType": "AwsApiCall",
  "managementEvent": true,
  "recipientAccountId": "555123456789",
  "eventCategory": "Management",
  "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "secretsmanager.us-east-1.amazonaws.com"
  }
}
```

### Sources

- [GetSecretValue API](https://docs.aws.amazon.com/secretsmanager/latest/apireference/API_GetSecretValue.html)
- [Secrets Manager CloudTrail logging](https://docs.aws.amazon.com/secretsmanager/latest/userguide/monitoring-cloudtrail.html)
- [CloudTrail log file entries for Secrets Manager](https://docs.aws.amazon.com/secretsmanager/latest/userguide/cloudtrail-entries.html)
- [MITRE ATT&CK T1555.006](https://attack.mitre.org/techniques/T1555/006/)
