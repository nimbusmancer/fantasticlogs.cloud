---
title: RemoveAccountFromOrganization
description: Removes a specified member account from an AWS organization.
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

The management account removes the specified member account from the AWS organization. This is not account closure and cannot be used to remove the management account. Standalone-account prerequisites and delegated-administrator status can prevent completion.

### Security Context

Unauthorized removal alters the cloud resource hierarchy to strip organization policy constraints and disrupt centralized oversight (`T1666` — Modify Cloud Resource Hierarchy). Approved divestiture or account migration is also legitimate. Loss of SCP constraints does not grant permissions by itself: IAM and other applicable controls still matter. Verify each security service's post-departure state instead of assuming all monitoring stopped.

The mapping describes a possible adversarial sequence, not a verdict on every occurrence.

### Log Source

CloudTrail management event with `eventSource: organizations.amazonaws.com` and `eventName: RemoveAccountFromOrganization`. AWS Organizations is a global service logged with `awsRegion: us-east-1`; search global-service event collection in the management account. Also correlate the separate `AccountDepartedOrganization` service event in management-account Event history (`LEFT` vs. `REMOVED` distinguishes self-departure from management removal).

### Key Fields

| Field | Investigation use |
| --- | --- |
| `requestParameters.accountId` | Member account being removed; distinct from the management-account caller. |
| `userIdentity`, `eventTime`, `sourceIPAddress`, `userAgent` | Attribute the management-account caller and correlate with approved work. |
| `recipientAccountId`, `awsRegion`, `requestID`, `eventID` | Management account, global Organizations recording Region (`us-east-1`), and correlation identifiers. |
| `errorCode`, `errorMessage` | Check request failures and confirm resulting membership state; `null` response alone is not proof of success. |

### What to Investigate

1. Confirm approved ownership changes and inspect errors, including standalone-account and delegated-administrator restrictions.
2. Verify membership state and correlate the management-account `AccountDepartedOrganization` record with the API request.
3. Recover prior organization policies (SCPs, RCPs) and assess effective permissions, independent trails, and security-service relationships separately.
4. Correlate with [LeaveOrganization](/events/aws-leaveorganization/) and subsequent account activity; verify approved governance and monitoring are restored.

### Sample Event

**Synthetic scenario.** An assumed role in management account `555700070007` requests removal of member account `555123456789`. The assumed-role record does not prove the preceding compromise path or unrestricted subsequent access. No top-level error is shown; exact CloudTrail field presence remains unverified against a captured event.

```json
{
  "eventVersion": "1.09",
  "userIdentity": {
    "type": "AssumedRole",
    "principalId": "AROAORGACCESSORG00723:draco-org-session",
    "arn": "arn:aws:sts::555700070007:assumed-role/OrgAccessRole/draco-org-session",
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
  "eventTime": "2026-04-15T19:46:18Z",
  "eventSource": "organizations.amazonaws.com",
  "eventName": "RemoveAccountFromOrganization",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "203.0.113.66",
  "userAgent": "aws-cli/2.15.30 Python/3.11.8 Linux/6.1.0-18-cloud-amd64 exe/x86_64.ubuntu.22 prompt/off command/organizations.remove-account-from-organization",
  "requestParameters": {
    "accountId": "555123456789"
  },
  "responseElements": null,
  "requestID": "90000000-0000-4000-8000-000110011100",
  "eventID": "90000000-0000-4000-8000-000110011101",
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

- [RemoveAccountFromOrganization API](https://docs.aws.amazon.com/organizations/latest/APIReference/API_RemoveAccountFromOrganization.html)
- [Account removal considerations](https://docs.aws.amazon.com/organizations/latest/userguide/orgs_manage_accounts_remove.html)
- [Service control policies (SCPs)](https://docs.aws.amazon.com/organizations/latest/userguide/orgs_manage_policies_scps.html)
- [Organizations CloudTrail logging](https://docs.aws.amazon.com/organizations/latest/userguide/orgs_cloudtrail-integration.html)
- [MITRE ATT&CK T1666](https://attack.mitre.org/techniques/T1666/)
