---
title: AssumeRoot
description: "Issues short-lived, task-scoped root credentials for an AWS Organizations member account."
tactics:
  - privilege-escalation
techniques:
  - T1548.005
csp: AWS
service: AWS - STS
tags: ["AWS", "STS"]
reviewNote: "Full audit reviewed: December 31, 2026 (AWS docs & MITRE ATT&CK v19.1). Sample is synthetic; exact AssumeRoot responseElements serialization requires lab capture."
---

### Event

Part of AWS IAM Centralized Root Access: allows an authorized principal in the AWS Organizations management account or IAM delegated administrator account to obtain temporary (maximum 900 seconds / 15 minutes) root credentials for a member account (`targetPrincipal`), strictly scoped to one AWS-managed `taskPolicyArn` (such as `IAMCreateRootUserPassword`, `IAMDeleteRootUserCredentials`, `IAMAuditRootUserCredentials`, `S3UnlockBucketPolicy`, or `SQSUnlockQueuePolicy`). `AssumeRoot` requires a **regional** STS endpoint (`sts.<region>.amazonaws.com`); it is unsupported on the legacy global endpoint.

### Security Context

Centralized root sessions eliminate standing member-account root credentials during normal administration, but an adversary who compromises the management account or delegated administrator can invoke `AssumeRoot` to obtain temporary task-scoped root privileges (`T1548.005` — Temporary Elevated Cloud Access, matching Azure PIM Role Activation and GCP `generateAccessToken`), such as unlocking restrictive S3 bucket policies (`S3UnlockBucketPolicy`) or provisioning member-account root credentials (`IAMCreateRootUserPassword`, where any durable persistence arises from subsequent member-account credential creation rather than the 15-minute `AssumeRoot` session itself). Every `AssumeRoot` call warrants tight alerting and ticket correlation.

### Log Source

AWS CloudTrail management event with `eventSource: sts.amazonaws.com` and `eventName: AssumeRoot`, logged as a **write** event (`readOnly: false`) in the **management or delegated administrator account** in the regional STS endpoint Region called. Denied `AssumeRoot` requests are logged only in the calling management or delegated administrator account and are not recorded in the target member account. Downstream actions executed with those credentials are logged in the **target member account** with `userIdentity.type: Root`, the issued temporary `ASIA` access key ID, and `userIdentity.sessionContext.assumedRoot: "true"` (matching the IAM/SCP global condition key `aws:AssumedRoot`), distinguishing centralized `AssumeRoot` activity from direct standing root-credential usage.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `requestParameters.targetPrincipal` | Target AWS Organizations member account ID (12 digits) or root ARN. |
| `requestParameters.taskPolicyArn.arn` | AWS-managed root task policy governing what the temporary root session can perform (watch `IAMCreateRootUserPassword` and `S3UnlockBucketPolicy`). |
| `requestParameters.durationSeconds` | Requested session duration (up to 900 seconds). |
| `responseElements.credentials.accessKeyId`, `responseElements.credentials.expiration` | Temporary `ASIA` key ID for correlating `Root` events in the target member account's CloudTrail. |
| `userIdentity`, `sourceIPAddress`, `userAgent` | Management/delegated-admin caller initiating the privileged root task. |
| `eventTime`, `awsRegion`, `recipientAccountId`, `requestID`, `eventID` | Timeline, regional STS endpoint Region, calling account, and correlation identifiers. |
| `errorCode`, `errorMessage` | Distinguish `AccessDenied` or unsupported-policy rejections from issued root sessions. |

### What to Investigate

1. Verify every `AssumeRoot` invocation immediately against an approved break-glass change ticket, paying close attention to `taskPolicyArn.arn`.
2. Pivot to the **target member account's** (`requestParameters.targetPrincipal`) CloudTrail logs for `userIdentity.accessKeyId` matching `responseElements.credentials.accessKeyId` (logged as `userIdentity.type: Root` with `userIdentity.sessionContext.assumedRoot: "true"`).
3. If `S3UnlockBucketPolicy` or `SQSUnlockQueuePolicy` was used, inspect subsequent [DeleteBucketPolicy](/events/aws-deletebucketpolicy/), [PutBucketPolicy](/events/aws-putbucketpolicy/), or S3 data access in the target account.
4. If `IAMCreateRootUserPassword` was used, correlate member-account root [ConsoleLogin](/events/aws-consolelogin/), [CreateAccessKey](/events/aws-createaccesskey/), and MFA changes.

### Sample Event

**Synthetic scenario.** An assumed role in management account `555700070007` invokes `AssumeRoot` on member account `555123456789` using task policy `S3UnlockBucketPolicy` for 900 seconds. Exact `responseElements.credentials` serialization and timestamp formatting remain unverified against a captured event.

```json
{
  "eventVersion": "1.09",
  "userIdentity": {
    "type": "AssumedRole",
    "principalId": "AROAORGACCESSORG00723:draco-root-task",
    "arn": "arn:aws:sts::555700070007:assumed-role/OrgAccessRole/draco-root-task",
    "accountId": "555700070007",
    "accessKeyId": "ASIAORGACCESSEXAMPL1",
    "sessionContext": {
      "sessionIssuer": {
        "type": "Role",
        "principalId": "AROAORGACCESSORG00723",
        "arn": "arn:aws:iam::555700070007:role/OrgAccessRole",
        "accountId": "555700070007",
        "userName": "OrgAccessRole"
      },
      "attributes": {
        "creationDate": "2026-04-15T19:42:51Z",
        "mfaAuthenticated": "false"
      }
    }
  },
  "eventTime": "2026-04-15T19:45:12Z",
  "eventSource": "sts.amazonaws.com",
  "eventName": "AssumeRoot",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "203.0.113.66",
  "userAgent": "aws-cli/2.15.30 Python/3.11.8 Linux/6.1.0-18-cloud-amd64 exe/x86_64.ubuntu.22 prompt/off command/sts.assume-root",
  "requestParameters": {
    "targetPrincipal": "555123456789",
    "taskPolicyArn": {
      "arn": "arn:aws:iam::aws:policy/root-task/S3UnlockBucketPolicy"
    },
    "durationSeconds": 900
  },
  "responseElements": {
    "credentials": {
      "accessKeyId": "ASIAROOTUNLOCKSESS01",
      "expiration": "Apr 15, 2026, 8:00:12 PM",
      "sessionToken": "<redacted-synthetic-session-token>"
    }
  },
  "requestID": "90000000-0000-4000-8000-000200000090",
  "eventID": "90000000-0000-4000-8000-000200000091",
  "readOnly": false,
  "eventType": "AwsApiCall",
  "managementEvent": true,
  "recipientAccountId": "555700070007",
  "eventCategory": "Management",
  "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "sts.us-east-1.amazonaws.com"
  }
}
```

### Sources

- [AssumeRoot API](https://docs.aws.amazon.com/STS/latest/APIReference/API_AssumeRoot.html)
- [Centrally manage root access for member accounts](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_root-enable-root-access.html)
- [IAM and STS CloudTrail logging](https://docs.aws.amazon.com/IAM/latest/UserGuide/cloudtrail-integration.html)
- [CloudTrail userIdentity element](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-user-identity.html)
- [MITRE ATT&CK T1548.005](https://attack.mitre.org/techniques/T1548/005/)
