---
title: AttachManagedPolicyToPermissionSet
description: "Attaches an AWS-managed IAM policy to an IAM Identity Center permission set."
tactics:
  - persistence
  - privilege-escalation
techniques:
  - T1098.003
csp: AWS
service: AWS - IAM Identity Center
tags: ["AWS", "IAM Identity Center", "SSO"]
reviewNote: "Full audit reviewed: November 28, 2026 (AWS docs & MITRE ATT&CK v19.1). Sample is synthetic; exact sso.amazonaws.com field casing requires lab capture."
---

### Event

Attaches an AWS-managed IAM policy (`managedPolicyArn`, such as `arn:aws:iam::aws:policy/AdministratorAccess`) to an AWS IAM Identity Center permission set (`permissionSetArn`). As with inline policies, updating an already-assigned permission set requires a subsequent `ProvisionPermissionSet` call to propagate the new policy attachment into assigned member accounts' `AWSReservedSSO_*` IAM roles.

### Security Context

Attaching `AdministratorAccess`, `PowerUserAccess`, or `IAMFullAccess` to an existing non-admin permission set escalates privileges across every AWS account and SSO principal bound to that permission set (T1098.003 — Additional Cloud Roles). Routine permission-set administration uses the same API, so alert specifically on high-privilege AWS-managed policies and unexpected callers.

### Log Source

AWS CloudTrail management event with `eventSource: sso.amazonaws.com` and `eventName: AttachManagedPolicyToPermissionSet`, logged in the **management or delegated administrator account** in the **home Region of the IAM Identity Center instance**. Inspect `requestParameters.managedPolicyArn`, `errorCode`, and `errorMessage`.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `requestParameters.instanceArn`, `requestParameters.permissionSetArn` | Target IAM Identity Center instance and permission set. |
| `requestParameters.managedPolicyArn` | AWS-managed policy ARN attached (flag `AdministratorAccess`, `IAMFullAccess`, `PowerUserAccess`, `SecurityAudit`). |
| `userIdentity`, `sourceIPAddress`, `userAgent` | Caller attribution in the management or delegated-admin account. |
| `eventTime`, `awsRegion`, `recipientAccountId`, `requestID`, `eventID` | Timeline, Identity Center home Region, admin account, and correlation identifiers. |
| `errorCode`, `errorMessage` | Distinguish `ConflictException` or `AccessDeniedException` from applied attachments. |

### What to Investigate

1. Confirm approval and inspect `requestParameters.managedPolicyArn` against the permission set's intended role tier.
2. Enumerate every AWS account and principal assigned to `requestParameters.permissionSetArn` (`ListAccountsForProvisionedPermissionSet` / `ListAccountAssignments`).
3. Check for a follow-on `ProvisionPermissionSet` call and member-account [AttachRolePolicy](/events/aws-attachrolepolicy/) events executed by `AWSServiceRoleForSSO`.
4. Correlate [PutInlinePolicyToPermissionSet](/events/aws-putinlinepolicytopermissionset/) and [CreateAccountAssignment](/events/aws-createaccountassignment/) calls in the same window.

### Sample Event

**Synthetic scenario.** An assumed role in management account `555700070007` attaches `arn:aws:iam::aws:policy/AdministratorAccess` to an existing IAM Identity Center permission set. Exact `sso.amazonaws.com` parameter casing remains unverified against a captured event.

```json
{
  "eventVersion": "1.09",
  "userIdentity": {
    "type": "AssumedRole",
    "principalId": "AROAORGACCESSORG00723:draco-sso-admin",
    "arn": "arn:aws:sts::555700070007:assumed-role/OrgAccessRole/draco-sso-admin",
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
  "eventTime": "2026-04-15T19:52:04Z",
  "eventSource": "sso.amazonaws.com",
  "eventName": "AttachManagedPolicyToPermissionSet",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "203.0.113.66",
  "userAgent": "aws-cli/2.15.30 Python/3.11.8 Linux/6.1.0-18-cloud-amd64 exe/x86_64.ubuntu.22 prompt/off command/sso-admin.attach-managed-policy-to-permission-set",
  "requestParameters": {
    "instanceArn": "arn:aws:sso:::instance/ssoins-72230123456789ab",
    "permissionSetArn": "arn:aws:sso:::permissionSet/ssoins-72230123456789ab/ps-0123456789abcdef",
    "managedPolicyArn": "arn:aws:iam::aws:policy/AdministratorAccess"
  },
  "responseElements": null,
  "requestID": "90000000-0000-4000-8000-000200000220",
  "eventID": "90000000-0000-4000-8000-000200000221",
  "readOnly": false,
  "eventType": "AwsApiCall",
  "managementEvent": true,
  "recipientAccountId": "555700070007",
  "eventCategory": "Management",
  "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "sso.us-east-1.amazonaws.com"
  }
}
```

### Sources

- [AttachManagedPolicyToPermissionSet API](https://docs.aws.amazon.com/singlesignon/latest/APIReference/API_AttachManagedPolicyToPermissionSet.html)
- [Logging IAM Identity Center API calls with CloudTrail](https://docs.aws.amazon.com/singlesignon/latest/userguide/logging-using-cloudtrail.html)
- [MITRE ATT&CK T1098.003](https://attack.mitre.org/techniques/T1098/003/)
