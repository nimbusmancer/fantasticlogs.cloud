---
title: ListSecrets
description: "Lists metadata for AWS Secrets Manager secrets in an account and Region."
tactics:
  - discovery
techniques:
  - T1526
csp: AWS
service: AWS - SecretsManager
tags: ["AWS", "SecretsManager"]
reviewNote: "Full audit reviewed: November 28, 2026 (AWS docs & MITRE ATT&CK v19.1). Sample is synthetic; not lab-captured."
---

### Event

Returns metadata (secret names, ARNs, descriptions, tags, rotation settings, and KMS key IDs) for AWS Secrets Manager secrets in the requested Region, optionally including secrets scheduled for deletion (`includePlannedDeletion`). It does **not** return secret values (`SecretString` or `SecretBinary`).

### Security Context

Adversaries routinely call `ListSecrets` during Cloud Service Discovery (T1526) to inventory high-value targets (database credentials, API keys, OAuth secrets) immediately before issuing bulk `GetSecretValue` calls. Console browsing, IaC tools, and inventory scanners also call `ListSecrets`, so correlate with unexpected callers, cross-Region sweeps, and subsequent secret reads.

### Log Source

AWS CloudTrail read-only (`readOnly: true`) management event with `eventSource: secretsmanager.amazonaws.com` and `eventName: ListSecrets`. Write-only CloudTrail trails do not capture read-only events; ensure Read or All management events are enabled.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `requestParameters.filters`, `requestParameters.includePlannedDeletion` | Narrowed search filters or queries specifically including pending-deletion secrets. |
| `userIdentity`, `sourceIPAddress`, `userAgent` | Caller attribution; distinguish CI/console admins from anomalous workload roles or CLI scripts. |
| `eventTime`, `awsRegion`, `recipientAccountId`, `requestID`, `eventID` | Timeline, Secrets Manager Region (watch multi-Region sweeps), account, and correlation IDs. |
| `errorCode`, `errorMessage` | Distinguish `AccessDeniedException` probing from successful enumeration. |

### What to Investigate

1. Confirm whether `userIdentity` normally enumerates Secrets Manager in this Region, or if a single-purpose workload role suddenly called `ListSecrets`.
2. Search immediately after `eventTime` for bursts of [GetSecretValue](/events/aws-getsecretvalue/) calls or parallel SSM Parameter Store reads ([GetParameter](/events/aws-getparameter/), [GetParameters](/events/aws-getparameters/), [GetParametersByPath](/events/aws-getparametersbypath/)).
3. Check for multi-Region `ListSecrets` sweeps from the same `userIdentity.accessKeyId` or `sourceIPAddress`.
4. Review the caller's IAM policy to determine whether `secretsmanager:ListSecrets` can be scoped down or removed for non-administrative workloads.

### Sample Event

**Synthetic scenario.** Draco enumerates Secrets Manager secrets in `us-east-1` with `includePlannedDeletion: true` using a long-term IAM user access key. No secret values are returned by this operation. Exact CloudTrail field presence remains unverified against a captured event.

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
  "eventTime": "2026-04-15T18:47:19Z",
  "eventSource": "secretsmanager.amazonaws.com",
  "eventName": "ListSecrets",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "203.0.113.66",
  "userAgent": "aws-cli/2.15.30 Python/3.11.8 Linux/6.1.0-18-cloud-amd64 exe/x86_64.ubuntu.22 prompt/off command/secretsmanager.list-secrets",
  "requestParameters": {
    "includePlannedDeletion": true,
    "maxResults": 100
  },
  "responseElements": null,
  "requestID": "90000000-0000-4000-8000-000200000020",
  "eventID": "90000000-0000-4000-8000-000200000021",
  "readOnly": true,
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

- [ListSecrets API](https://docs.aws.amazon.com/secretsmanager/latest/apireference/API_ListSecrets.html)
- [Secrets Manager CloudTrail logging](https://docs.aws.amazon.com/secretsmanager/latest/userguide/monitoring-cloudtrail.html)
- [MITRE ATT&CK T1526](https://attack.mitre.org/techniques/T1526/)
