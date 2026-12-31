---
title: GetParametersByPath
description: "Retrieves all Parameter Store parameters under a hierarchy path, optionally recursively and decrypted."
tactics:
  - credential-access
techniques:
  - T1555.006
csp: AWS
service: AWS - SSM
tags: ["AWS", "SSM"]
reviewNote: "Full audit reviewed: December 31, 2026 (AWS docs & MITRE ATT&CK v19.1). Sample is synthetic; not lab-captured."
---

### Event

Retrieves paginated Parameter Store parameters under a specified hierarchical `path` (such as `/` or `/prod/`). When `recursive: true` and `withDecryption: true` are set, a single paginated sequence can extract and decrypt every `SecureString` parameter across an entire application subtree — or the entire Region if `path: "/"` is queried.

### Security Context

Unlike `GetParameter` (which requires knowing each parameter name), `GetParametersByPath` with `path: "/"` and `recursive: true` lets an adversary discover and dump all hierarchical secrets in one sweep (T1555.006 — Cloud Secrets Management Stores). Microservices legitimately load their own `/app/env/` prefix on startup, so prioritize detections on broad root-level paths (`/`), `recursive: true` combined with `withDecryption: true`, and unexpected callers or external IPs.

### Log Source

AWS CloudTrail read-only (`readOnly: true`) management event with `eventSource: ssm.amazonaws.com` and `eventName: GetParametersByPath`. Write-only CloudTrail trails do not capture read-only events; ensure Read or All management events are enabled. CloudTrail omits returned parameter names and values (`responseElements: null`).

### Key Fields

| Field | Investigation value |
| --- | --- |
| `requestParameters.path` | Hierarchy prefix queried; `"/"` targets every hierarchical parameter in the Region. |
| `requestParameters.recursive`, `requestParameters.withDecryption` | High-risk combination (`true` + `true`) enabling bulk recursive secret extraction. |
| `requestParameters.nextToken` | Pagination marker indicating multi-page extraction across many parameters. |
| `userIdentity`, `sourceIPAddress`, `userAgent` | Caller attribution and client context; compare against approved microservice paths. |
| `eventTime`, `awsRegion`, `recipientAccountId`, `requestID`, `eventID` | Timeline, SSM Region, account, and correlation identifiers. |
| `errorCode`, `errorMessage` | Distinguish `AccessDeniedException` attempts from successful bulk reads. |

### What to Investigate

1. Compare `requestParameters.path`, `recursive`, and `withDecryption` against the calling workload's expected prefix; flag root (`"/"`) or cross-application path reads immediately.
2. Inventory every parameter currently stored under `requestParameters.path` (and its version history) to scope which secrets were potentially exposed, since CloudTrail does not list returned keys.
3. Correlate [GetParameter](/events/aws-getparameter/), [GetParameters](/events/aws-getparameters/), [GetSecretValue](/events/aws-getsecretvalue/), and companion `kms.amazonaws.com` `Decrypt` logs (`requestParameters.encryptionContext.PARAMETER_ARN`) in the same time window—which uniquely identify every decrypted `SecureString` parameter ARN returned during the sweep despite `responseElements: null` (when Read management events are logged and KMS is not excluded).
4. Rotate all `SecureString` credentials under the accessed hierarchy if unauthorized access is confirmed.

### Sample Event

**Synthetic scenario.** Draco calls `GetParametersByPath` at the root hierarchy `"/"` with `recursive: true` and `withDecryption: true` using a long-term IAM user access key. `requestParameters.nextToken`, `errorCode`, and `errorMessage` are absent on this first-page successful request; CloudTrail records `responseElements: null` and does not enumerate which parameters were returned. Exact CloudTrail field presence remains unverified against a captured event.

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
  "eventTime": "2026-04-15T21:35:08Z",
  "eventSource": "ssm.amazonaws.com",
  "eventName": "GetParametersByPath",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "203.0.113.66",
  "userAgent": "aws-cli/2.15.30 Python/3.11.8 Linux/6.1.0-18-cloud-amd64 exe/x86_64.ubuntu.22 prompt/off command/ssm.get-parameters-by-path",
  "requestParameters": {
    "path": "/",
    "recursive": true,
    "withDecryption": true
  },
  "responseElements": null,
  "requestID": "90000000-0000-4000-8000-000200000060",
  "eventID": "90000000-0000-4000-8000-000200000061",
  "readOnly": true,
  "eventType": "AwsApiCall",
  "managementEvent": true,
  "recipientAccountId": "555123456789",
  "eventCategory": "Management",
  "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "ssm.us-east-1.amazonaws.com"
  }
}
```

### Sources

- [GetParametersByPath API](https://docs.aws.amazon.com/systems-manager/latest/APIReference/API_GetParametersByPath.html)
- [SSM CloudTrail logging](https://docs.aws.amazon.com/systems-manager/latest/userguide/logging-using-cloudtrail.html)
- [How Parameter Store uses AWS KMS](https://docs.aws.amazon.com/systems-manager/latest/userguide/parameter-store-encryption.html)
- [MITRE ATT&CK T1555.006](https://attack.mitre.org/techniques/T1555/006/)
