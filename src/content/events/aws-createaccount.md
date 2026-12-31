---
title: CreateAccount
description: "Requests creation of an AWS Organizations member account."
tactics:
  - persistence
techniques:
  - T1136.003
csp: AWS
service: AWS - Organizations
tags: ["AWS", "Organizations"]
reviewNote: "Full audit reviewed: December 31, 2026 (AWS docs & MITRE ATT&CK v19.1). Sample is synthetic; Organizations timestamp format awaits lab capture."
---

### Event

Creates an AWS Organizations member account asynchronously from the organization management account. The request supplies a unique root email address, account name, optional billing access setting, and optional cross-account administration role name (default `OrganizationAccountAccessRole`). `IN_PROGRESS` is not completed creation; correlate the request ID (`car-*`) with `DescribeCreateAccountStatus` or the `CreateAccountResult` service event.

### Security Context

Unauthorized member-account creation can establish shadow cloud infrastructure for resource abuse, staging, or persistent access (`T1136.003`). Approved account vending (Control Tower / Account Factory) uses the same API routinely. Creating a member account does not automatically grant access into existing member accounts; effective access depends on SCPs, trust policies, and credentials inside the new account.

### Log Source

AWS CloudTrail management event (`readOnly: false`) with `eventSource: organizations.amazonaws.com` and `eventName: CreateAccount`. AWS Organizations is a global service hosted in `us-east-1`, and `CreateAccount` is logged in the **organization management account** in `us-east-1`. AWS Organizations automatically redacts PII in CloudTrail `CreateAccount` records, replacing `requestParameters.email`, `requestParameters.accountName`, and `responseElements.createAccountStatus.accountName` with `"****"`. Ensure global/management-account logs are collected and inspect `errorCode`/`errorMessage` alongside the asynchronous `CreateAccountResult` service event.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `userIdentity`, `sourceIPAddress`, `userAgent` | Management-account caller and session context; compare against approved account-vending automation. |
| `requestParameters.email`, `requestParameters.accountName` | Automatically redacted to `"****"` by AWS Organizations in CloudTrail (along with `responseElements.createAccountStatus.accountName`); retrieve the real root email and account name via `DescribeAccount` once the account ID is created. |
| `requestParameters.roleName`, `requestParameters.iamUserAccessToBilling` | Cross-account administration role created in the new account and billing access setting. |
| `responseElements.createAccountStatus.id`, `responseElements.createAccountStatus.state` | Asynchronous request ID (`car-*`) and initial status (`IN_PROGRESS`) for correlating completion. |
| `eventTime`, `recipientAccountId`, `eventID`, `requestID` | Timeline, management account ID, and correlation identifiers. |
| `errorCode`, `errorMessage` | Distinguish rejected creation requests from accepted asynchronous jobs. |

### What to Investigate

1. Confirm the recorded outcome and compare the management-account caller, timing, and `roleName` with approved account-vending tickets.
2. Follow `responseElements.createAccountStatus.id` through `DescribeCreateAccountStatus` or the `CreateAccountResult` service event to confirm `SUCCEEDED` or `FAILED` and recover the resulting 12-digit member account ID.
3. Because CloudTrail redacts `email` and `accountName` to `"****"`, call `organizations:DescribeAccount` on the new account ID to verify whether the root email belongs to a controlled corporate domain or an unfamiliar external address.
4. Review applied SCPs, root access settings, and subsequent `AssumeRole` or workload activity in the new account.

### Sample Event

**Synthetic scenario.** An IAM user (`hermione`), authenticated via an MFA-verified temporary IAM user session (`ASIA` key with `sessionContext`), requests a sandbox member account from the management account (`555700070007`). AWS Organizations redacts `email` and `accountName` to `"****"` in CloudTrail. The response reports `IN_PROGRESS`; completion and resulting account ID require separate correlation. Exact `requestedTimestamp` formatting has not been verified against a lab capture.

```json
{
  "eventVersion": "1.09",
  "userIdentity": {
    "type": "IAMUser",
    "principalId": "AIDAHERMIONE000ADMIN2",
    "arn": "arn:aws:iam::555700070007:user/hermione",
    "accountId": "555700070007",
    "accessKeyId": "ASIAHERMIONEEXAMPL23",
    "userName": "hermione",
    "sessionContext": {
      "attributes": {
        "creationDate": "2026-04-15T13:42:11Z",
        "mfaAuthenticated": "true"
      }
    }
  },
  "eventTime": "2026-04-15T16:08:55Z",
  "eventSource": "organizations.amazonaws.com",
  "eventName": "CreateAccount",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "198.51.100.42",
  "userAgent": "aws-cli/2.15.30 Python/3.11.8 Linux/6.1.0-18-cloud-amd64 exe/x86_64.ubuntu.22 prompt/off command/organizations.create-account",
  "requestParameters": {
    "email": "****",
    "accountName": "****",
    "iamUserAccessToBilling": "DENY",
    "roleName": "OrganizationAccountAccessRole"
  },
  "responseElements": {
    "createAccountStatus": {
      "id": "car-0123456789abcdef0123456789abcdef",
      "accountName": "****",
      "state": "IN_PROGRESS",
      "requestedTimestamp": "Apr 15, 2026, 4:08:55 PM"
    }
  },
  "requestID": "90000000-0000-4000-8000-000001111110",
  "eventID": "90000000-0000-4000-8000-000001111111",
  "readOnly": false,
  "eventType": "AwsApiCall",
  "managementEvent": true,
  "recipientAccountId": "555700070007",
  "eventCategory": "Management",
  "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "organizations.us-east-1.amazonaws.com"
  }
}
```

### Sources

- [CreateAccount API](https://docs.aws.amazon.com/organizations/latest/APIReference/API_CreateAccount.html)
- [Logging AWS Organizations API calls with CloudTrail](https://docs.aws.amazon.com/organizations/latest/userguide/orgs_cloudtrail-integration.html)
- [MITRE ATT&CK T1136.003](https://attack.mitre.org/techniques/T1136/003/)
