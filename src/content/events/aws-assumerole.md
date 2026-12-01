---
title: AssumeRole
description: Returns temporary security credentials for assuming an IAM role. Allows an entity
  (user, service, or account) to act with the role's permissions.
tactics:
  - privilege-escalation
  - lateral-movement
  - initial-access
  - stealth
techniques:
  - T1548.005
  - T1078.004
  - T1550.001
csp: AWS
service: AWS - STS
tags: ["AWS", "STS"]
reviewNote: "Full audit reviewed: November 30, 2026 (AWS docs & MITRE ATT&CK v19.1 cross-cloud parity pass). Sample is synthetic; not lab-captured."
---

### Event

`AssumeRole` requests temporary security credentials for an IAM role. Successful credentials act as a role session, subject to applicable identity, resource, session, and organization policies; assuming a role does not automatically confer administrator access.

### Security Context

The useful signal is the relationship between the caller, target role, and subsequent actions. An unfamiliar cross-account assumption or an unexpected jump to a privileged role deserves review.

**Legitimate uses:** deployment tooling, approved cross-account administration, and applications switching into a designated role. Compare against known caller-to-role relationships rather than alerting on every assumption.

**Mapping rationale:** a compromised cloud identity can request temporary elevated role sessions (`T1548.005` — Temporary Elevated Cloud Access, matching GCP `generateAccessToken` and Azure PIM Role Activation) or use trusted cross-account role access for entry, stealth, and movement (`T1078.004`, `T1550.001`). These are contextual possibilities, not outcomes proved by every `AssumeRole` record. SAML and OIDC federation use distinct APIs (`AssumeRoleWithSAML`, `AssumeRoleWithWebIdentity`).

### Log Source

CloudTrail records this STS operation as a **read management event** (`readOnly: true`), even though it issues credentials; a write-only trail misses it. Search for `eventSource: sts.amazonaws.com` and `eventName: AssumeRole`. Calls to the legacy global STS endpoint (`sts.amazonaws.com`) log in `us-east-1`, whereas calls to regional endpoints (`sts.<region>.amazonaws.com`) log in that respective Region. On success, CloudTrail records `responseElements.credentials.accessKeyId`, `sessionToken`, and `expiration`, while omitting `secretAccessKey`.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `userIdentity.arn` | Identify the caller, including an existing assumed-role session. |
| `requestParameters.roleArn` | Identify the target role and account. |
| `requestParameters.roleSessionName`, `requestParameters.sourceIdentity` | Correlation clues when present; a plausible session name is caller-chosen and not proof of legitimacy. |
| `responseElements.assumedRoleUser.arn` | Identify the resulting role session on success. |
| `responseElements.credentials.accessKeyId` | Pivot to later events whose `userIdentity.accessKeyId` matches this temporary `ASIA` key. |
| `eventTime`, `awsRegion`, `sourceIPAddress`, `eventID`, `requestID` | Timeline, endpoint Region, caller IP, and correlation identifiers. |
| `errorCode`, `errorMessage` | Distinguish a denied assumption from issued credentials. |

### What to Investigate

1. Check whether the caller-to-role relationship is expected. Compare the request with a deployment, support session, or approved cross-account workflow.
2. Inspect the target role's trust and permission policies. Look for preceding [UpdateAssumeRolePolicy](/events/aws-updateassumerolepolicy/) activity that could have opened access.
3. Trace subsequent API calls using the returned `ASIA` key ID and role-session ARN. Examine sensitive reads, permission changes, and [StopLogging](/events/aws-stoplogging/) rather than treating credential issuance as the end of the investigation.
4. If the caller was already an assumed role, work backward through that session as well. For cross-account assumptions, check CloudTrail in both the source and target accounts.

### Sample Event

**Synthetic scenario — expected administration.** An IAM user (`hermione`) calls `sts:AssumeRole` with static CLI credentials to assume `GraphornAdminRole`. The returned session ARN and temporary `ASIA` key illustrate the pivot into later activity. The `sessionToken` value is a synthetic placeholder; CloudTrail omits `secretAccessKey`.

```json
{
  "eventVersion": "1.09",
  "userIdentity": {
    "type": "IAMUser",
    "principalId": "AIDAHERMIONE000ADMIN2",
    "arn": "arn:aws:iam::555123456789:user/hermione",
    "accountId": "555123456789",
    "accessKeyId": "AKIAHERMIONEEXAMPL23",
    "userName": "hermione"
  },
  "eventTime": "2026-04-15T13:42:11Z",
  "eventSource": "sts.amazonaws.com",
  "eventName": "AssumeRole",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "198.51.100.42",
  "userAgent": "aws-cli/2.15.30 Python/3.11.8 Linux/6.1.0-18-cloud-amd64 exe/x86_64.ubuntu.22 prompt/off command/sts.assume-role",
  "requestParameters": {
    "roleArn": "arn:aws:iam::555123456789:role/GraphornAdminRole",
    "roleSessionName": "hermione-graphorn-session",
    "sourceIdentity": "hermione",
    "durationSeconds": 3600
  },
  "responseElements": {
    "credentials": {
      "accessKeyId": "ASIAGRAPHORNSESSON23",
      "sessionToken": "<encoded session token blob>",
      "expiration": "Apr 15, 2026, 2:42:11 PM"
    },
    "assumedRoleUser": {
      "assumedRoleId": "AROAGRAPHORNADMINRO23:hermione-graphorn-session",
      "arn": "arn:aws:sts::555123456789:assumed-role/GraphornAdminRole/hermione-graphorn-session"
    },
    "sourceIdentity": "hermione"
  },
  "requestID": "90000000-0000-4000-8000-000000000001",
  "eventID": "90000000-0000-4000-8000-000000000010",
  "readOnly": true,
  "resources": [
    {
      "accountId": "555123456789",
      "type": "AWS::IAM::Role",
      "ARN": "arn:aws:iam::555123456789:role/GraphornAdminRole"
    }
  ],
  "eventType": "AwsApiCall",
  "managementEvent": true,
  "recipientAccountId": "555123456789",
  "eventCategory": "Management",
  "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "sts.us-east-1.amazonaws.com"
  }
}
```

### Sources

- [AssumeRole API and session permissions](https://docs.aws.amazon.com/STS/latest/APIReference/API_AssumeRole.html)
- [Logging IAM and STS calls with CloudTrail](https://docs.aws.amazon.com/IAM/latest/UserGuide/cloudtrail-integration.html)
- [CloudTrail record contents](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-record-contents.html)
- [MITRE ATT&CK T1548.005](https://attack.mitre.org/techniques/T1548/005/)
- [MITRE ATT&CK T1078.004](https://attack.mitre.org/techniques/T1078/004/)
- [MITRE ATT&CK T1550.001](https://attack.mitre.org/techniques/T1550/001/)
