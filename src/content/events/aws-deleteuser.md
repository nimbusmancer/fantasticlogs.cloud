---
title: DeleteUser
description: "Deletes an IAM user after dependent credentials and associations are removed."
tactics:
  - impact
techniques:
  - T1531
csp: AWS
service: AWS - IAM
tags: ["AWS", "IAM"]
reviewNote: "Full audit reviewed: November 27, 2026 (AWS docs & MITRE ATT&CK v19.1). Sample is synthetic; not lab-captured."
---

### Event

Programmatic deletion requires prior cleanup of the user's password, access keys, signing certificates, SSH public keys, service-specific credentials, MFA associations, inline policies, managed-policy attachments, and group memberships. Remaining dependencies can produce `DeleteConflict`. Console workflows may handle cleanup separately.

### Security Context

Unauthorized deletion can remove legitimate access (T1531); offboarding is normal. This removes an IAM identity, not the AWS account or resources the user created. Recreating a name does not restore the original unique user ID or all references to it.

### Log Source

AWS CloudTrail management event with `eventSource: iam.amazonaws.com` and `eventName: DeleteUser`. IAM is a global service logged with `awsRegion: us-east-1`; include IAM global-service events in collection rather than searching only a workload's Region. Check `errorCode` and `errorMessage`; a `null` response alone does not establish success or failure.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `requestParameters.userName` | Target user; recover its prior stable user ID and dependencies. |
| `userIdentity`, `sourceIPAddress`, `userAgent` | Caller attribution and supporting context; distinguish caller from target. |
| `errorCode`, `errorMessage` | `DeleteConflict` and other failures distinguish attempts from completed removal. |
| `eventTime`, `awsRegion`, `recipientAccountId`, `eventID`, `requestID` | Timeline, global IAM recording Region (`us-east-1`), and correlation identifiers. |

### What to Investigate

1. Confirm the outcome and compare the caller, target, and timing with an approved workflow. Review failed attempts separately.
2. Validate the offboarding or response approval and confirm deletion rather than assuming all dependencies were removed.
3. Correlate [DeleteLoginProfile](/events/aws-deleteloginprofile/), [DeleteAccessKey](/events/aws-deleteaccesskey/), group removals, and policy changes. There is no mandatory single event order.
4. Assess affected operators and workloads using historical identity and resource-policy records; distinguish user deletion from data destruction.

### Sample Event

**Synthetic scenario.** Draco targets `hermione` for deletion using a long-term IAM user access key. The sample does not contain the required cleanup history or prove that response activity was disrupted. Exact CloudTrail field presence remains unverified against a captured event.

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
  "eventTime": "2026-04-15T20:01:48Z",
  "eventSource": "iam.amazonaws.com",
  "eventName": "DeleteUser",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "203.0.113.66",
  "userAgent": "aws-cli/2.15.30 Python/3.11.8 Linux/6.1.0-18-cloud-amd64 exe/x86_64.ubuntu.22 prompt/off command/iam.delete-user",
  "requestParameters": {
    "userName": "hermione"
  },
  "responseElements": null,
  "requestID": "90000000-0000-4000-8000-000100000000",
  "eventID": "90000000-0000-4000-8000-000100000001",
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

- [DeleteUser API](https://docs.aws.amazon.com/IAM/latest/APIReference/API_DeleteUser.html)
- [IAM CloudTrail logging](https://docs.aws.amazon.com/IAM/latest/UserGuide/cloudtrail-integration.html)
- [MITRE ATT&CK T1531](https://attack.mitre.org/techniques/T1531/)
