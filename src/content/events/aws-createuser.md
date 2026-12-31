---
title: CreateUser
description: "Creates an IAM user without automatically creating sign-in credentials."
tactics:
  - persistence
techniques:
  - T1136.003
csp: AWS
service: AWS - IAM
tags: ["AWS", "IAM"]
reviewNote: "Full audit reviewed: December 31, 2026 (AWS docs & MITRE ATT&CK v19.1). Sample is synthetic; not lab-captured."
---

### Event

Creates an IAM user, optionally with tags, a path, and a permissions boundary. Access keys, console passwords, group memberships, and identity-policy grants are separate API calls.

### Security Context

An unauthorized IAM user can establish a persistent backdoor account (`T1136.003`), though user creation alone grants neither credentials nor permissions. Normal onboarding and automation use the same API.

### Log Source

AWS CloudTrail management event (`readOnly: false`) with `eventSource: iam.amazonaws.com` and `eventName: CreateUser`. IAM is a global service logged in `us-east-1`; include IAM global-service events in collection. Check `errorCode` and `errorMessage`.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `userIdentity` | Caller and credential context; distinguish the caller from the created user. |
| `requestParameters.userName`, `requestParameters.path`, `requestParameters.tags` | New IAM user name and optional path/tags (distinct from `userIdentity.userName`). |
| `requestParameters.permissionsBoundary` | Optional permissions boundary ARN limiting identity grants. |
| `responseElements.user.arn`, `responseElements.user.userId` | Returned ARN and stable `AIDA*` user ID (distinguishes deletion and recreation). |
| `eventTime`, `recipientAccountId`, `eventID`, `requestID` | Timeline, account, and correlation identifiers. |
| `sourceIPAddress`, `userAgent` | Supporting context; neither proves malicious intent. |
| `errorCode`, `errorMessage` | Distinguish failed attempts from created users. |

### What to Investigate

1. Confirm the request outcome, calling identity, and approved onboarding ticket. Review failed attempts separately.
2. Inspect any supplied `permissionsBoundary` and tags.
3. Correlate [CreateAccessKey](/events/aws-createaccesskey/) and [CreateLoginProfile](/events/aws-createloginprofile/) to verify whether usable credentials were minted for the user.
4. Review [AttachUserPolicy](/events/aws-attachuserpolicy/), [PutUserPolicy](/events/aws-putuserpolicy/), and [AddUserToGroup](/events/aws-addusertogroup/) calls granting permissions, plus subsequent API activity by the new user.

### Sample Event

**Synthetic scenario.** An IAM user (`draco`) creates `luna`. Optional `requestParameters.path`, `tags`, and `permissionsBoundary` were not supplied in this synthetic request (defaulting `path` to `"/"`), and no credentials or permissions are created in this event. Exact CloudTrail field presence has not been verified against a lab capture.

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
  "eventTime": "2026-04-16T01:31:08Z",
  "eventSource": "iam.amazonaws.com",
  "eventName": "CreateUser",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "203.0.113.66",
  "userAgent": "aws-cli/2.15.30 Python/3.11.8 Linux/6.1.0-18-cloud-amd64 exe/x86_64.ubuntu.22 prompt/off command/iam.create-user",
  "requestParameters": {
    "userName": "luna"
  },
  "responseElements": {
    "user": {
      "path": "/",
      "userName": "luna",
      "userId": "AIDA0666LUNA0BACKDOOR",
      "arn": "arn:aws:iam::555123456789:user/luna",
      "createDate": "Apr 16, 2026, 1:31:08 AM"
    }
  },
  "requestID": "90000000-0000-4000-8000-000010100100",
  "eventID": "90000000-0000-4000-8000-000010100101",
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

- [CreateUser API](https://docs.aws.amazon.com/IAM/latest/APIReference/API_CreateUser.html)
- [IAM CloudTrail logging](https://docs.aws.amazon.com/IAM/latest/UserGuide/cloudtrail-integration.html)
- [Policy evaluation](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic.html)
- [Creating IAM users](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_users_create.html)
- [MITRE ATT&CK T1136.003](https://attack.mitre.org/techniques/T1136/003/)
