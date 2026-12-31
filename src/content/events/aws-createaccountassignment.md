---
title: CreateAccountAssignment
description: "Assigns an IAM Identity Center (SSO) user or group to a permission set in a target AWS account."
tactics:
  - persistence
  - privilege-escalation
techniques:
  - T1098.003
csp: AWS
service: AWS - IAM Identity Center
tags: ["AWS", "IAM Identity Center", "SSO"]
reviewNote: "Full audit reviewed: December 31, 2026 (AWS docs & MITRE ATT&CK v19.1). Sample is synthetic; exact sso.amazonaws.com field casing requires lab capture."
---

### Event

Grants an AWS IAM Identity Center user or group (`principalId`, `principalType`) access to a target AWS account (`targetId`, `targetType: AWS_ACCOUNT`) using a specified `permissionSetArn`. AWS asynchronously creates or updates the corresponding `AWSReservedSSO_<PermissionSetName>_<hash>` IAM role inside the target account (`status: IN_PROGRESS` → `SUCCEEDED`).

### Security Context

In modern multi-account AWS environments managed through IAM Identity Center, `CreateAccountAssignment` is the primary control-plane mechanism for granting cross-account administrative access (T1098.003 — Additional Cloud Roles). An attacker who compromises the Organizations management account or IAM Identity Center delegated administrator can assign an attacker-controlled SSO user or group to an `AdministratorAccess` permission set across production or security accounts. Routine onboarding and Terraform/SCIM provisioning generate the same event, so verify against approved access requests.

### Log Source

AWS CloudTrail management event with `eventSource: sso.amazonaws.com` and `eventName: CreateAccountAssignment`, logged in the **management or delegated administrator account** in the **home Region of the IAM Identity Center instance** (not necessarily `us-east-1`). In the target member account, correlate the resulting `CreateRole` / `AttachRolePolicy` actions performed by `AWSServiceRoleForSSO`.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `requestParameters.instanceArn` | IAM Identity Center instance ARN. |
| `requestParameters.targetId`, `requestParameters.targetType` | Target AWS account ID (`AWS_ACCOUNT`) receiving the assignment. |
| `requestParameters.permissionSetArn` | Permission set granted. Resolve metadata (`Name`, `SessionDuration`) via `DescribePermissionSet`, then enumerate effective permissions with `ListManagedPoliciesInPermissionSet`, `ListCustomerManagedPolicyReferencesInPermissionSet`, `GetInlinePolicyForPermissionSet`, and `GetPermissionsBoundaryForPermissionSet`. |
| `requestParameters.principalId`, `requestParameters.principalType` | Identity Store GUID of the `USER` or `GROUP` receiving access (resolve human name via Identity Store `DescribeUser`/`DescribeGroup`). |
| `responseElements.accountAssignmentCreationStatus` | Asynchronous provisioning `requestId` and initial `status` (`IN_PROGRESS`). |
| `userIdentity`, `sourceIPAddress`, `userAgent` | Caller attribution in the management/delegated-admin account. |
| `eventTime`, `awsRegion`, `recipientAccountId`, `requestID`, `eventID` | Timeline, Identity Center home Region, admin account, and correlation identifiers. |
| `errorCode`, `errorMessage` | Distinguish `ConflictException` or `AccessDeniedException` from active assignments. |

### What to Investigate

1. Confirm approval and resolve `requestParameters.principalId` (Identity Store user/group) and `requestParameters.permissionSetArn` (effective permissions).
2. Inspect `requestParameters.targetId` — prioritize assignments targeting the management account, security/log-archive accounts, or production accounts.
3. Correlate nearby [PutInlinePolicyToPermissionSet](/events/aws-putinlinepolicytopermissionset/), [AttachManagedPolicyToPermissionSet](/events/aws-attachmanagedpolicytopermissionset/), and Identity Store `CreateGroupMembership` (`eventSource: identitystore.amazonaws.com`; or legacy `AddMemberToGroup` on `sso-directory.amazonaws.com`) changes.
4. Search the target account's CloudTrail for subsequent federated `AssumeRoleWithSAML` / `AWSReservedSSO_*` sessions matching the newly assigned principal.

### Sample Event

**Synthetic scenario.** An assumed role in management account `555700070007` assigns an IAM Identity Center user GUID to a permission set in production account `555123456789`. Exact `sso.amazonaws.com` parameter casing (`principalId` vs. `PrincipalId`) remains unverified against a captured event.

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
  "eventTime": "2026-04-15T19:50:14Z",
  "eventSource": "sso.amazonaws.com",
  "eventName": "CreateAccountAssignment",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "203.0.113.66",
  "userAgent": "aws-cli/2.15.30 Python/3.11.8 Linux/6.1.0-18-cloud-amd64 exe/x86_64.ubuntu.22 prompt/off command/sso-admin.create-account-assignment",
  "requestParameters": {
    "instanceArn": "arn:aws:sso:::instance/ssoins-72230123456789ab",
    "targetId": "555123456789",
    "targetType": "AWS_ACCOUNT",
    "permissionSetArn": "arn:aws:sso:::permissionSet/ssoins-72230123456789ab/ps-0123456789abcdef",
    "principalType": "USER",
    "principalId": "9067abcdef-1111-2222-3333-444455556666"
  },
  "responseElements": {
    "accountAssignmentCreationStatus": {
      "status": "IN_PROGRESS",
      "requestId": "90000000-0000-4000-8000-000200000200",
      "targetId": "555123456789",
      "targetType": "AWS_ACCOUNT",
      "permissionSetArn": "arn:aws:sso:::permissionSet/ssoins-72230123456789ab/ps-0123456789abcdef",
      "principalType": "USER",
      "principalId": "9067abcdef-1111-2222-3333-444455556666"
    }
  },
  "requestID": "90000000-0000-4000-8000-000200000200",
  "eventID": "90000000-0000-4000-8000-000200000201",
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

- [CreateAccountAssignment API](https://docs.aws.amazon.com/singlesignon/latest/APIReference/API_CreateAccountAssignment.html)
- [Logging IAM Identity Center API calls with CloudTrail](https://docs.aws.amazon.com/singlesignon/latest/userguide/logging-using-cloudtrail.html)
- [MITRE ATT&CK T1098.003](https://attack.mitre.org/techniques/T1098/003/)
