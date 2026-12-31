---
title: UpdateAccessKey
description: "Sets an IAM access key to Active or Inactive."
tactics:
  - persistence
  - privilege-escalation
  - impact
techniques:
  - T1098
  - T1531
csp: AWS
service: AWS - IAM
tags: ["AWS", "IAM"]
reviewNote: "Full audit reviewed: December 31, 2026 (AWS docs & MITRE ATT&CK v19.1). Sample is synthetic; not lab-captured."
---

### Event

Changes an existing long-term IAM access key's status. `Inactive` disables its use; `Active` permits its use subject to the owner's permissions. This operation does not create a key, reveal its secret, or change the secret value, and it cannot target a temporary `ASIA` session key. If `userName` is omitted, IAM resolves the user from the signing credentials.

### Security Context

Unauthorized deactivation may disrupt legitimate access or automation (T1531), while reactivating an inactive key—especially for another, higher-privileged IAM user via `requestParameters.userName`—can support persistent access or privilege escalation via Account Manipulation (T1098). Reactivation is useful to an adversary only if they hold the corresponding secret access key; the key ID alone is insufficient. Other keys, console access, and already-issued STS sessions require separate assessment.

### Log Source

AWS CloudTrail management event with `eventSource: iam.amazonaws.com` and `eventName: UpdateAccessKey`. IAM is a global service logged with `awsRegion: us-east-1`; include global-service events in collection rather than searching only a workload's Region. Check `errorCode` and `errorMessage`; a `null` response alone does not establish success or failure.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `requestParameters.accessKeyId` | Target long-term `AKIA` key; distinguish it from `userIdentity.accessKeyId`. |
| `requestParameters.userName` | Key owner when specified; may differ from the caller. |
| `requestParameters.status` | Requested state (`Active` vs. `Inactive`); distinguish deactivation from reactivation. |
| `userIdentity`, `sourceIPAddress`, `userAgent` | Caller attribution and supporting client context. |
| `eventTime`, `awsRegion`, `recipientAccountId`, `requestID`, `eventID` | Timeline, global IAM recording Region (`us-east-1`), account, and correlation identifiers. |
| `errorCode`, `errorMessage` | Distinguish denied status changes from completed updates. |

### What to Investigate

1. Confirm the outcome and compare the caller, target key, and timing with an approved workflow. Review failed attempts separately.
2. Recover key ownership, prior status, `GetAccessKeyLastUsed` evidence, and the approved rotation or incident record.
3. Correlate [CreateAccessKey](/events/aws-createaccesskey/) and [DeleteAccessKey](/events/aws-deleteaccesskey/) in CloudTrail, and check application/workload logs (not CloudTrail) for dependent workload authentication failures—API requests using an `Inactive` IAM access key fail at pre-authentication (`InvalidClientTokenId` / `UnrecognizedClientException`) and are **never** recorded in AWS CloudTrail.
4. Check other credentials and issued temporary sessions separately; verify whether a reactivated key was immediately used.

### Sample Event

**Synthetic scenario.** Draco sets Hermione's long-term access key (`AKIAHERMIONEEXAMPL01`) to `Inactive` using his long-term IAM user access key. This example illustrates deactivation, not reactivation, and does not affect temporary STS sessions already issued. Exact CloudTrail field presence remains unverified against a captured event.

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
  "eventTime": "2026-04-15T21:18:24Z",
  "eventSource": "iam.amazonaws.com",
  "eventName": "UpdateAccessKey",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "203.0.113.66",
  "userAgent": "aws-cli/2.15.30 Python/3.11.8 Linux/6.1.0-18-cloud-amd64 exe/x86_64.ubuntu.22 prompt/off command/iam.update-access-key",
  "requestParameters": {
    "userName": "hermione",
    "accessKeyId": "AKIAHERMIONEEXAMPL01",
    "status": "Inactive"
  },
  "responseElements": null,
  "requestID": "90000000-0000-4000-8000-000111000000",
  "eventID": "90000000-0000-4000-8000-000111000001",
  "readOnly": false,
  "eventType": "AwsApiCall",
  "managementEvent": true,
  "recipientAccountId": "555123456789",
  "eventCategory": "Management",
  "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "iam.amazonaws.com"
  }
}
```

### Sources

- [UpdateAccessKey API](https://docs.aws.amazon.com/IAM/latest/APIReference/API_UpdateAccessKey.html)
- [IAM CloudTrail logging](https://docs.aws.amazon.com/IAM/latest/UserGuide/cloudtrail-integration.html)
- [MITRE ATT&CK T1098](https://attack.mitre.org/techniques/T1098/)
- [MITRE ATT&CK T1531](https://attack.mitre.org/techniques/T1531/)
