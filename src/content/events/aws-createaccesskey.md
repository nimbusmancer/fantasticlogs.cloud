---
title: CreateAccessKey
description: Creates a new long-term access key for an IAM user, enabling programmatic access to
  AWS services.
tactics:
  - persistence
  - privilege-escalation
techniques:
  - T1098.001
csp: AWS
service: AWS - IAM
tags: ["AWS", "IAM"]
reviewNote: "Full audit reviewed: November 27, 2026 (AWS docs & MITRE ATT&CK v19.1). Sample is synthetic; not lab-captured."
---

### Event

`CreateAccessKey` creates a long-term programmatic credential (`AKIA*`) for an IAM user. When called without a `userName` parameter, it targets the calling user—including the AWS account root user if called with root credentials—so inspect `userIdentity` and `responseElements.accessKey.userName` rather than assuming `requestParameters.userName` is always populated.

### Security Context

An attacker who can create an access key for another identity may gain durable programmatic access through that identity (`T1098.001`). The impact depends on the target's permissions; creating a key does not itself add privileges to the target user.

**Legitimate uses:** documented key rotation or provisioning for a workload that still uses IAM user credentials. Cross-user creation can be approved administration, so compare the actor, target, and change record.

**Mapping rationale:** adding a credential to an existing account supports Additional Cloud Credentials (`T1098.001`) when used to retain or extend access. A successful creation is not, by itself, evidence that the new key was used.

### Log Source

AWS CloudTrail management event (`readOnly: false`) with `eventSource: iam.amazonaws.com` and `eventName: CreateAccessKey`. IAM is a global service logged in `us-east-1`; include write management events and global-service activity in your trail. On success, CloudTrail logs `responseElements.accessKey.accessKeyId` and omits `secretAccessKey`.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `userIdentity.arn`, `userIdentity.accessKeyId` | Identify who requested the new credential and which key/session they used. |
| `requestParameters.userName` | Identify the requested target when present; omission targets the calling identity (including root). |
| `responseElements.accessKey.userName` | Confirm the resulting key owner on success. |
| `responseElements.accessKey.accessKeyId` | Pivot to subsequent API use of the newly minted `AKIA` key; do not confuse it with the caller's key. |
| `eventTime`, `recipientAccountId`, `eventID`, `requestID` | Timeline, account, and correlation identifiers. |
| `errorCode`, `errorMessage` | Separate unsuccessful attempts (e.g., 2-key limit or `AccessDenied`) from completed creation. |

### What to Investigate

1. Confirm the target user and compare its access with the creator's. Explain any cross-user creation using the approved workflow, not just display names.
2. Search later events for the **new** `AKIA` key ID (`userIdentity.accessKeyId`). Check its first observed origin, services accessed, and whether activity matches the expected workload.
3. Review nearby [AttachUserPolicy](/events/aws-attachuserpolicy/) and [PutUserPolicy](/events/aws-putuserpolicy/) calls for changes to the target's permissions.
4. For an expected rotation, look for [UpdateAccessKey](/events/aws-updateaccesskey/) or [DeleteAccessKey](/events/aws-deleteaccesskey/) affecting the old key. Creation alone does not prove rotation finished.

### Sample Event

**Synthetic scenario — approved provisioning.** An IAM user (`hermione`), authenticated via an MFA-verified temporary IAM user session (`ASIA` key with `sessionContext`), creates an `AKIA` key for `ron`. The returned `responseElements.accessKey.accessKeyId` is the pivot into later activity; CloudTrail omits `secretAccessKey`.

```json
{
  "eventVersion": "1.09",
  "userIdentity": {
    "type": "IAMUser",
    "principalId": "AIDAHERMIONE000ADMIN2",
    "arn": "arn:aws:iam::555123456789:user/hermione",
    "accountId": "555123456789",
    "accessKeyId": "ASIAHERMIONEEXAMPL23",
    "userName": "hermione",
    "sessionContext": {
      "attributes": {
        "creationDate": "2026-04-15T13:42:11Z",
        "mfaAuthenticated": "true"
      }
    }
  },
  "eventTime": "2026-04-15T14:07:33Z",
  "eventSource": "iam.amazonaws.com",
  "eventName": "CreateAccessKey",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "198.51.100.42",
  "userAgent": "aws-cli/2.15.30 Python/3.11.8 Linux/6.1.0-18-cloud-amd64 exe/x86_64.ubuntu.22 prompt/off command/iam.create-access-key",
  "requestParameters": {
    "userName": "ron"
  },
  "responseElements": {
    "accessKey": {
      "userName": "ron",
      "accessKeyId": "AKIARONWEASLEYEXMP23",
      "status": "Active",
      "createDate": "Apr 15, 2026, 2:07:33 PM"
    }
  },
  "requestID": "90000000-0000-4000-8000-000000000001",
  "eventID": "90000000-0000-4000-8000-000000000010",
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

- [CreateAccessKey API](https://docs.aws.amazon.com/IAM/latest/APIReference/API_CreateAccessKey.html)
- [Logging IAM and STS calls](https://docs.aws.amazon.com/IAM/latest/UserGuide/cloudtrail-integration.html)
- [CloudTrail record fields](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-record-contents.html)
- [MITRE ATT&CK T1098.001](https://attack.mitre.org/techniques/T1098/001/)
