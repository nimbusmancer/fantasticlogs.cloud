---
title: LeaveOrganization
description: Removes the calling member account from its AWS organization.
tactics:
  - defense-impairment
techniques:
  - T1666
csp: AWS
service: AWS - Organizations
tags: ["AWS", "Organizations"]
reviewNote: "Full audit reviewed: November 30, 2026 (AWS docs & MITRE ATT&CK v19.1). Sample is synthetic; not lab-captured."
---

### Event

A member account requests its own departure from its AWS organization. The management account cannot leave through this operation; an SCP can deny the request. Standalone-account prerequisites and delegated-administrator status can prevent completion.

### Security Context

Unauthorized departure alters the cloud resource hierarchy to remove organization policy constraints and disrupt centralized oversight (`T1666` — Modify Cloud Resource Hierarchy). Approved divestiture or account migration is also legitimate. Loss of SCP constraints does not grant permissions by itself: IAM and other applicable controls still matter. Verify each security service's post-departure state instead of assuming all monitoring stopped.

The mapping describes a possible adversarial sequence, not a verdict on every occurrence.

### Log Source

CloudTrail management event with `eventSource: organizations.amazonaws.com` and `eventName: LeaveOrganization`. AWS Organizations is a global service logged with `awsRegion: us-east-1`; search global-service event collection in the calling member account. Also correlate the separate `AccountDepartedOrganization` service event in management-account Event history (`LEFT` vs. `REMOVED` distinguishes self-departure from management removal).

### Key Fields

| Field | Investigation value |
| --- | --- |
| `userIdentity`, `userIdentity.accountId` | Calling member account and principal; this operation has no target-account request parameter. |
| `sourceIPAddress`, `userAgent` | Client origin and tool context for attributing the request. |
| `recipientAccountId`, `awsRegion`, `eventTime`, `requestID`, `eventID` | Calling account, global Organizations recording Region (`us-east-1`), timestamp, and correlation identifiers. |
| `errorCode`, `errorMessage` | Check request failures (for example, `ConstraintViolationException`) and confirm resulting membership state; `null` response alone is not proof of success. |

### What to Investigate

1. Confirm approved ownership changes and inspect errors, including standalone-account and delegated-administrator restrictions.
2. Verify membership state and correlate the management-account `AccountDepartedOrganization` record with the API request.
3. Recover prior organization policies (SCPs, RCPs) and assess effective permissions, independent trails, and security-service relationships separately.
4. Correlate with [RemoveAccountFromOrganization](/events/aws-removeaccountfromorganization/) and subsequent account activity; verify approved governance and monitoring are restored.

### Sample Event

**Synthetic scenario.** Draco requests departure from member account `555123456789` using a long-term IAM user access key. No SCP contents or security-service shutdown is demonstrated. No top-level error is shown; exact CloudTrail field presence remains unverified against a captured event.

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
  "eventTime": "2026-04-15T22:18:54Z",
  "eventSource": "organizations.amazonaws.com",
  "eventName": "LeaveOrganization",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "203.0.113.66",
  "userAgent": "aws-cli/2.15.30 Python/3.11.8 Linux/6.1.0-18-cloud-amd64 exe/x86_64.ubuntu.22 prompt/off command/organizations.leave-organization",
  "requestParameters": null,
  "responseElements": null,
  "requestID": "90000000-0000-4000-8000-000101001110",
  "eventID": "90000000-0000-4000-8000-000101001111",
  "readOnly": false,
  "eventType": "AwsApiCall",
  "managementEvent": true,
  "recipientAccountId": "555123456789",
  "eventCategory": "Management",
  "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "organizations.us-east-1.amazonaws.com"
  }
}
```

### Sources

- [LeaveOrganization API](https://docs.aws.amazon.com/organizations/latest/APIReference/API_LeaveOrganization.html)
- [Account removal considerations](https://docs.aws.amazon.com/organizations/latest/userguide/orgs_manage_accounts_remove.html)
- [Service control policies (SCPs)](https://docs.aws.amazon.com/organizations/latest/userguide/orgs_manage_policies_scps.html)
- [Organizations CloudTrail logging](https://docs.aws.amazon.com/organizations/latest/userguide/orgs_cloudtrail-integration.html)
- [MITRE ATT&CK T1666](https://attack.mitre.org/techniques/T1666/)
