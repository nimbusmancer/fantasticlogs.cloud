---
title: GetAccountAuthorizationDetails
description: "Retrieves a paginated snapshot of all IAM users, groups, roles, and policies in an AWS account."
tactics:
  - discovery
techniques:
  - T1087.004
  - T1069.003
csp: AWS
service: AWS - IAM
tags: ["AWS", "IAM"]
reviewNote: "Full audit reviewed: November 28, 2026 (AWS docs & MITRE ATT&CK v19.1). Sample is synthetic; not lab-captured."
---

### Event

Returns comprehensive IAM configuration details for the account — including users, groups, roles, inline policies, customer-managed policies, and AWS-managed policy attachments — in a single paginated API call (filterable via `requestParameters.filter`).

### Security Context

Because a single read permission (`iam:GetAccountAuthorizationDetails`) maps every privilege-escalation path, role trust policy, group membership, and permissions boundary in the account, this API is heavily favored by cloud attack frameworks (Pacu, CloudFox, PMapper, AWS BloodHound collectors) for Cloud Account and Cloud Groups Discovery (T1087.004 and T1069.003). CSPM scanners, IAM Access Analyzer integrations, and compliance audits also invoke it legitimately, so baseline known scanner roles and alert on unexpected callers.

### Log Source

AWS CloudTrail read-only (`readOnly: true`) management event with `eventSource: iam.amazonaws.com` and `eventName: GetAccountAuthorizationDetails`. IAM is a global service logged with `awsRegion: us-east-1`, and write-only CloudTrail trails do not capture read-only events; ensure Read or All management events plus global-service events are enabled.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `requestParameters.filter` | Requested entity classes (`User`, `Role`, `Group`, `LocalManagedPolicy`, `AWSManagedPolicy`); omission requests all types. |
| `requestParameters.marker`, `requestParameters.maxItems` | Pagination cursors indicating multi-page full-account IAM enumeration. |
| `userIdentity`, `sourceIPAddress`, `userAgent` | Caller attribution; compare against approved CSPM/audit roles. |
| `eventTime`, `awsRegion`, `recipientAccountId`, `requestID`, `eventID` | Timeline, global IAM recording Region (`us-east-1`), account, and correlation identifiers. |
| `errorCode`, `errorMessage` | Distinguish `AccessDenied` reconnaissance attempts from successful full IAM dumps. |

### What to Investigate

1. Confirm whether `userIdentity` is an authorized CSPM/security scanner or an anomalous user/workload role.
2. Check for repeated paginated calls (`requestParameters.marker`) within seconds indicating a full account IAM dump.
3. Correlate preceding [GetCallerIdentity](/events/aws-getcalleridentity/) probes and subsequent privilege-escalation attempts ([AttachRolePolicy](/events/aws-attachrolepolicy/), [CreatePolicyVersion](/events/aws-createpolicyversion/), [UpdateAssumeRolePolicy](/events/aws-updateassumerolepolicy/), [PassRole](/events/aws-passrole/)).
4. Review whether the calling identity legitimately needs `iam:GetAccountAuthorizationDetails` or broad `ReadOnlyAccess` / `SecurityAudit` policies.

### Sample Event

**Synthetic scenario.** Draco calls `GetAccountAuthorizationDetails` without filters using a long-term IAM user access key to enumerate all users, roles, groups, and managed policies in account `555123456789`. CloudTrail records `responseElements: null` for read-only IAM calls. Exact CloudTrail field presence remains unverified against a captured event.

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
  "eventTime": "2026-04-15T18:46:05Z",
  "eventSource": "iam.amazonaws.com",
  "eventName": "GetAccountAuthorizationDetails",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "203.0.113.66",
  "userAgent": "aws-cli/2.15.30 Python/3.11.8 Linux/6.1.0-18-cloud-amd64 exe/x86_64.ubuntu.22 prompt/off command/iam.get-account-authorization-details",
  "requestParameters": {
    "maxItems": 1000
  },
  "responseElements": null,
  "requestID": "90000000-0000-4000-8000-000200000010",
  "eventID": "90000000-0000-4000-8000-000200000011",
  "readOnly": true,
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

- [GetAccountAuthorizationDetails API](https://docs.aws.amazon.com/IAM/latest/APIReference/API_GetAccountAuthorizationDetails.html)
- [IAM CloudTrail logging](https://docs.aws.amazon.com/IAM/latest/UserGuide/cloudtrail-integration.html)
- [MITRE ATT&CK T1087.004](https://attack.mitre.org/techniques/T1087/004/)
- [MITRE ATT&CK T1069.003](https://attack.mitre.org/techniques/T1069/003/)
